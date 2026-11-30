"""Explicit plugin registration. Import plugin modules at worker startup, never crawl packages."""

import math
import re

from attacksurf.domain.scanners import Scanner, ScanProfile
from attacksurf.domain.scope import HttpPermission

MAX_TIMEOUT_SECONDS = 240


class ScannerRegistry:
    def __init__(self) -> None:
        self._scanners: dict[str, type[Scanner]] = {}

    def register[T: Scanner](self, scanner: type[T]) -> type[T]:
        if scanner.name in self._scanners:
            raise ValueError(f"duplicate scanner {scanner.name!r}")
        if not re.fullmatch(r"[a-z][a-z0-9_.]{0,99}", scanner.name):
            raise ValueError("invalid scanner name")
        if scanner.queue not in {"passive", "active", "analysis"}:
            raise ValueError("invalid scanner queue")
        if not scanner.asset_types:
            raise ValueError("scanner needs asset types")
        if (
            not math.isfinite(scanner.timeout_seconds)
            or not 0 < scanner.timeout_seconds <= MAX_TIMEOUT_SECONDS
        ):
            raise ValueError("scanner timeout must be between 0 and 240 seconds")
        active_grants = (
            ("a target HTTP grant", scanner.grant.http is HttpPermission.TARGET),
            ("a zone-transfer grant", scanner.grant.zone_transfer),
            ("a tls grant", scanner.grant.tls),
        )
        for label, enabled in active_grants:
            if enabled:
                if not scanner.requires_verification:
                    raise ValueError(f"{label} requires requires_verification")
                if scanner.queue != "active":
                    raise ValueError(f"{label} must use the active queue")
        if scanner.queue == "analysis" and (
            scanner.grant.http is not HttpPermission.NONE
            or scanner.grant.http_hosts
            or scanner.grant.dns_lookups > 0
            or scanner.grant.authoritative_dns
            or scanner.grant.zone_transfer
            or scanner.grant.rdap
            or scanner.grant.tls
        ):
            raise ValueError("analysis scanners must not declare network grants")
        self._scanners[scanner.name] = scanner
        return scanner

    def get(self, name: str) -> Scanner:
        try:
            return self._scanners[name]()
        except KeyError:
            raise ValueError(f"unknown scanner {name!r}") from None

    def validate(self, profile: ScanProfile) -> None:
        queues: set[str] = set()
        for stage, names in (("discover", profile.discover), ("checks", profile.checks)):
            if len(names) != len(set(names)):
                raise ValueError("duplicate scanner in profile stage")
            for name in names:
                # `get` also enforces the full plugin contract (grant, asset types, timeout).
                scanner = self.get(name)
                if scanner.queue == "analysis" and stage == "discover":
                    raise ValueError("analysis scanners cannot be used in discover stage")
                queues.add(scanner.queue)
        if "analysis" in queues and queues != {"analysis"}:
            raise ValueError("analysis profiles cannot mix network and analysis scanners")
        if profile.max_discovered_assets is not None and profile.max_discovered_assets < 1:
            raise ValueError("max_discovered_assets must be positive")


registry = ScannerRegistry()
register_scanner = registry.register

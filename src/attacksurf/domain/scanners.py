"""The scanner boundary: validated data, never ORM objects or tenant-selected IDs."""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Protocol, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

from attacksurf.domain.assets import AssetError, AssetType, RelationKind, normalize_asset_value
from attacksurf.domain.findings import MAX_LOCATION_LENGTH, Confidence, EvidenceKind, Severity
from attacksurf.domain.jobs import JobError
from attacksurf.domain.net import ScannerRuntime
from attacksurf.domain.references import MAX_STATIC_REFERENCES, StaticReference
from attacksurf.domain.rules import is_valid_rule_id
from attacksurf.domain.scope import HttpPermission, ScopeError

MAX_EVIDENCE_BYTES = 64 * 1024
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_OBSERVATIONS = 1000
MAX_ASSET_DETAILS_BYTES = 16 * 1024


class ScannerError(JobError):
    """Safe scanner failure; never interpolate evidence or upstream errors."""


class OutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AssetRef(OutputModel):
    type: AssetType
    value: str = Field(min_length=1, max_length=2048)

    @model_validator(mode="after")
    def normalize(self) -> Self:
        try:
            object.__setattr__(self, "value", normalize_asset_value(self.type, self.value))
        except AssetError:
            raise ValueError("invalid asset value") from None
        return self


class DiscoveredRelation(OutputModel):
    from_asset: AssetRef
    to_asset: AssetRef
    kind: RelationKind


class AssetObservation(OutputModel):
    """Metadata and an optional lifecycle claim about an asset the scanner just observed.

    `details` is merged top-level into `Asset.details` (a scanner replaces its own subtree, e.g.
    `dns`, without clobbering another scanner's keys). `active=None` means "details only";
    persistence applies `active` only to discovered assets, so a scanner can never deactivate a
    root the org added itself.
    """

    asset: AssetRef
    details: dict[str, JsonValue] = Field(default_factory=dict)
    active: bool | None = None

    @model_validator(mode="after")
    def cap_details(self) -> Self:
        if (
            len(json.dumps(self.details, ensure_ascii=False, allow_nan=False).encode())
            > MAX_ASSET_DETAILS_BYTES
        ):
            raise ValueError("asset details exceed the byte limit")
        return self


class RawEvidence(OutputModel):
    kind: EvidenceKind = EvidenceKind.RAW
    data: dict[str, JsonValue]

    @model_validator(mode="after")
    def cap_size(self) -> Self:
        # Match what we store, not Python's in-memory size or ASCII character count.
        if (
            len(json.dumps(self.data, ensure_ascii=False, allow_nan=False).encode())
            > MAX_EVIDENCE_BYTES
        ):
            raise ValueError("evidence exceeds the byte limit")
        return self


class RawFinding(OutputModel):
    rule_id: str = Field(max_length=100)
    asset: AssetRef | None = None  # None means the input asset
    location: str = Field(default="", max_length=MAX_LOCATION_LENGTH)
    confidence: Confidence = Confidence.HIGH
    severity: Severity | None = None
    remediation_context: dict[str, str] = Field(default_factory=dict, max_length=20)
    evidence: tuple[RawEvidence, ...] = Field(default=(), max_length=10)
    # The source itself declares this result ignored (a repository's `.gitleaksignore`, #217).
    # Not a user decision: stored and shown as suppressed with the reason, never dropped.
    suppressed: bool = False
    suppression_reason: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def validate_rule(self) -> Self:
        if not is_valid_rule_id(self.rule_id):
            raise ValueError("invalid rule id")
        if self.suppressed != (self.suppression_reason is not None):
            raise ValueError("a suppressed finding needs exactly one reason")
        return self


class ScanOutput(OutputModel):
    assets: tuple[AssetRef, ...] = Field(default=(), max_length=1000)
    relations: tuple[DiscoveredRelation, ...] = Field(default=(), max_length=2000)
    findings: tuple[RawFinding, ...] = Field(default=(), max_length=1000)
    # Per-asset metadata and lifecycle claims; details are capped per observation and the whole
    # output is capped again below.
    observations: tuple[AssetObservation, ...] = Field(default=(), max_length=MAX_OBSERVATIONS)
    # Assets that are wildcard DNS zones rather than individual hosts. Persistence stores a
    # marker in `Asset.details`, so later resolution must not treat names under them as real.
    wildcard_zones: tuple[AssetRef, ...] = Field(default=(), max_length=100)
    # Static analyzer candidates are not asset declarations. Persistence checks current ownership.
    static_references: tuple[StaticReference, ...] | None = Field(
        default=None, max_length=MAX_STATIC_REFERENCES
    )

    @model_validator(mode="after")
    def cap_size(self) -> Self:
        if len(self.model_dump_json().encode()) > MAX_OUTPUT_BYTES:
            raise ValueError("scanner output exceeds the byte limit")
        return self


_HOSTNAME = re.compile(r"(?=.{1,253}$)([a-z0-9_-]{1,63}\.)*[a-z0-9-]{1,63}")
_ANALYZER_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
ALLOWED_WEB_PORTS = frozenset({80, 443, 8000, 8080, 8443, 8888})
DEFAULT_HTTP_PORTS = frozenset({80, 443})
DEFAULT_TLS_PORTS = frozenset({443})
ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
DEFAULT_HTTP_METHODS = frozenset({"GET"})
DEFAULT_HTTP_PATHS = frozenset({"/"})
MAX_HTTP_PATHS = 50
MAX_HTTP_PATH_LENGTH = 128
SOFT_404_PATH_RE = re.compile(r"^/attacksurf-not-found-[0-9a-f]{16,32}$")
_CTRL_CHAR_MAX = 0x20
_DEL_CHAR = 0x7F


def has_unsafe_http_path(path: str) -> bool:
    """Reject backslashes, control chars, or `.`/`..` segments in a scanner HTTP request path."""
    return (
        "\\" in path
        or any(ord(ch) < _CTRL_CHAR_MAX or ord(ch) == _DEL_CHAR for ch in path)
        or any(segment in {".", ".."} for segment in path.split("/"))
    )


@dataclass(frozen=True)
class ScannerGrant:
    """What a plugin declared it may reach; the gate enforces it on every request."""

    http: HttpPermission = HttpPermission.NONE
    http_hosts: frozenset[str] = frozenset()  # public data services the scanner may query
    http_ports: frozenset[int] = DEFAULT_HTTP_PORTS
    http_methods: frozenset[str] = DEFAULT_HTTP_METHODS
    http_paths: frozenset[str] = DEFAULT_HTTP_PATHS
    soft_404_probe: bool = False
    follow_redirects: bool = True
    dns_lookups: int = 0  # cap on resolver calls per run
    sandbox_analyzers: frozenset[str] = frozenset()  # analyzers the plugin may run (ADR 0016)
    # Read-only SOA/DNSKEY queries to the target zone's own nameservers (ADR 0026).
    authoritative_dns: bool = False
    # One AXFR attempt per nameserver of the target's own zone; active, needs ownership.
    zone_transfer: bool = False
    # Registration data for the target's registrable domain via the IANA RDAP bootstrap.
    rdap: bool = False
    # Guarded TLS handshakes on the target host and allowlisted web ports (ADR 0033).
    tls: bool = False
    tls_ports: frozenset[int] = DEFAULT_TLS_PORTS

    def __post_init__(self) -> None:
        if self.http is HttpPermission.SERVICES and not self.http_hosts:
            raise ValueError("a services grant needs at least one http host")
        if self.http is not HttpPermission.SERVICES and self.http_hosts:
            raise ValueError("http hosts are only meaningful for services")
        _validate_port_grant(
            enabled=self.http is HttpPermission.TARGET,
            ports=self.http_ports,
            default_ports=DEFAULT_HTTP_PORTS,
            field="http_ports",
            purpose="target http",
        )
        _validate_target_http_grant(
            enabled=self.http is HttpPermission.TARGET,
            methods=self.http_methods,
            paths=self.http_paths,
            soft_404_probe=self.soft_404_probe,
        )
        _validate_port_grant(
            enabled=self.tls,
            ports=self.tls_ports,
            default_ports=DEFAULT_TLS_PORTS,
            field="tls_ports",
            purpose="tls",
        )
        if self.dns_lookups < 0:
            raise ValueError("negative dns budget")
        for host in self.http_hosts:
            if not _HOSTNAME.fullmatch(host) or "." not in host:
                raise ValueError("invalid http host")
        for analyzer in self.sandbox_analyzers:
            if not _ANALYZER_NAME.fullmatch(analyzer):
                raise ValueError("invalid analyzer name")


def _validate_target_http_grant(
    *,
    enabled: bool,
    methods: frozenset[str],
    paths: frozenset[str],
    soft_404_probe: bool,
) -> None:
    if not enabled:
        if methods != DEFAULT_HTTP_METHODS:
            raise ValueError("http_methods is only meaningful for target http")
        if paths != DEFAULT_HTTP_PATHS:
            raise ValueError("http_paths is only meaningful for target http")
        if soft_404_probe:
            raise ValueError("soft_404_probe is only meaningful for target http")
        return
    if not methods or not methods <= ALLOWED_HTTP_METHODS:
        raise ValueError("http_methods must be a non-empty subset of GET, HEAD, OPTIONS")
    if not paths or len(paths) > MAX_HTTP_PATHS:
        raise ValueError(f"http_paths must contain 1 to {MAX_HTTP_PATHS} paths")
    for path in paths:
        if (
            not path.startswith("/")
            or len(path) > MAX_HTTP_PATH_LENGTH
            or "?" in path
            or "#" in path
            or "//" in path
            or has_unsafe_http_path(path)
        ):
            raise ValueError(f"invalid http_paths entry: {path!r}")


def _validate_port_grant(
    *,
    enabled: bool,
    ports: frozenset[int],
    default_ports: frozenset[int],
    field: str,
    purpose: str,
) -> None:
    if not enabled and ports != default_ports:
        raise ValueError(f"{field} is only meaningful when {purpose} is enabled")
    if enabled:
        if not ports:
            raise ValueError(f"a {purpose} grant needs at least one port")
        if not ports <= ALLOWED_WEB_PORTS:
            raise ValueError(f"{field} contains a port outside the allowed web ports")


@dataclass(frozen=True)
class ScanContext:
    org_id: UUID
    scan_id: UUID
    root_asset: AssetRef
    profile: str
    runtime: ScannerRuntime | None = None  # set by the worker after the gate approves the run
    # The profile's per-root discovery cap, so a discovery scanner can stop before producing
    # more output than persistence would admit.
    max_discovered_assets: int | None = None
    # ADR 0022 marks wildcard zones in Asset.details; a resolver must not deactivate a zone
    # just because one random name under it has no records of its own.
    target_is_wildcard: bool = False
    # Read-only snapshot of target `Asset.details` (e.g. `technologies` for web component checks).
    target_details: Mapping[str, JsonValue] = field(default_factory=lambda: MappingProxyType({}))
    # Uploaded/fetched artifact ID when an analysis scanner inspects an artifact in the sandbox.
    artifact_id: UUID | None = None
    repo_commit_sha: str | None = None  # authorized fetched revision for this scan


@dataclass(frozen=True)
class ScanProfile:
    name: str
    discover: tuple[str, ...] = ()
    checks: tuple[str, ...] = ()
    # Profile-level cap shared by every scanner in it, e.g. discovered assets per root.
    max_discovered_assets: int | None = None


class Scanner(Protocol):
    name: str
    asset_types: frozenset[AssetType]
    queue: str
    requires_verification: bool
    timeout_seconds: float
    # Declared, enforced network budget: anything a plugin does beyond this is denied by the
    # gate. Immutable (frozensets) so one instance can't widen it after registration.
    grant: ScannerGrant

    def run(self, ctx: ScanContext, asset: AssetRef) -> ScanOutput: ...


class ScannerGate(Protocol):
    def check(self, ctx: ScanContext, asset: AssetRef, scanner: Scanner) -> ScannerRuntime:
        """Validate/authorize the run and return its adapters. Raises `ScopeError` on denial."""
        ...


class UnconfiguredGate:
    """Tests and unconfigured processes: fail closed until a real gate is wired."""

    def check(self, ctx: ScanContext, asset: AssetRef, scanner: Scanner) -> ScannerRuntime:
        raise ScopeError("Scanner execution is disabled: no network gate is configured. (#12)")


ClosedGate = UnconfiguredGate  # older name kept for callers/tests written before #12

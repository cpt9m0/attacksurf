"""Validated static endpoint candidates shared by code and future binary analyzers."""

import ipaddress
import re
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from attacksurf.domain.assets import InvalidAssetValue, normalize_hostname, normalize_ip

MAX_STATIC_REFERENCES = 100
_STORAGE_SCHEMES = frozenset({"s3", "gs", "az"})
_INTERNAL_ZONES = ("internal", "intranet", "local", "localhost", "corp", "lan", "home.arpa")
_PRIVATE_RANGES = tuple(
    ipaddress.ip_network(net)
    # Shared carrier address space is not publicly routable either.
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
)
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_BUCKET = re.compile(r"[a-z0-9](?:[a-z0-9._-]{0,220}[a-z0-9])?", re.ASCII)


class StaticReference(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    host: str = Field(min_length=1, max_length=253)
    scheme: Literal["http", "https", "s3", "gs", "az"] | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    in_config: bool = False

    @model_validator(mode="after")
    def normalize(self) -> Self:
        if self.port is not None and not self.is_web:
            raise ValueError("port requires a web origin")
        host = self.host.lower().removesuffix(".")
        if self.scheme in _STORAGE_SCHEMES:
            if not _BUCKET.fullmatch(host):
                raise ValueError("invalid storage name")
        else:
            try:
                host = normalize_ip(host)
            except InvalidAssetValue:
                if not _LABEL.fullmatch(host) or host.isdigit():
                    try:
                        host = normalize_hostname(host)
                    except InvalidAssetValue:
                        raise ValueError("invalid reference hostname") from None
        object.__setattr__(self, "host", host)
        if (self.scheme, self.port) in {("http", 80), ("https", 443)}:
            object.__setattr__(self, "port", None)
        return self

    @property
    def is_web(self) -> bool:
        return self.scheme in {"http", "https"}

    @property
    def dns_host(self) -> str | None:
        if self.scheme in _STORAGE_SCHEMES or self.address is not None or self.is_internal:
            return None
        return self.host

    @property
    def address(self) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
        try:
            return ipaddress.ip_address(self.host)
        except ValueError:
            return None

    @property
    def is_internal(self) -> bool:
        if self.scheme in _STORAGE_SCHEMES:
            return False
        address = self.address
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if address is not None:
            return (
                address.is_loopback
                or address.is_link_local
                or any(address in network for network in _PRIVATE_RANGES)
            )
        return "." not in self.host or any(
            self.host.endswith(f".{zone}") or self.host == zone for zone in _INTERNAL_ZONES
        )

    @property
    def value(self) -> str:
        if self.scheme is None:
            return self.host
        host = f"[{self.host}]" if ":" in self.host else self.host
        port = "" if self.port is None else f":{self.port}"
        return f"{self.scheme}://{host}{port}"

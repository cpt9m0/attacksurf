"""OSV offline vulnerability database sync domain types and constants (#93, ADR 0018)."""

from dataclasses import dataclass
from datetime import datetime
from typing import IO, Protocol

from attacksurf.domain.scanners import ScannerGrant
from attacksurf.domain.scope import HttpPermission

OSV_HOST = "osv-vulnerabilities.storage.googleapis.com"
OSV_GRANT = ScannerGrant(
    http=HttpPermission.SERVICES,
    http_hosts=frozenset({OSV_HOST}),
    dns_lookups=10,
)

# Exact OSV GCS bucket ecosystem directory names for the 8 supported ecosystems (#93).
# Cargo packages live under `crates.io` in OSV.
OSV_ECOSYSTEMS: tuple[str, ...] = (
    "PyPI",
    "npm",
    "Go",
    "Maven",
    "crates.io",
    "RubyGems",
    "Packagist",
    "NuGet",
)

OSV_MAX_SNAPSHOT_AGE_DAYS = 7
OSV_MAX_ECOSYSTEM_BYTES = 512 * 1024 * 1024  # 512 MiB per ecosystem archive
OSV_MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB total snapshot cap


class OsvSyncError(Exception):
    """Safe OSV snapshot download or storage failure; never carries raw upstream internals."""


@dataclass(frozen=True)
class OsvEcosystemDigest:
    """One downloaded OSV ecosystem archive within a snapshot."""

    ecosystem: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class OsvSnapshotSummary:
    """Metadata recorded when an OSV snapshot is atomically swapped into place."""

    snapshot_id: str
    synced_at: datetime
    sha256: str
    total_bytes: int
    ecosystems: tuple[OsvEcosystemDigest, ...]


class OsvDownloadStream(Protocol):
    """Streaming, size-capped HTTPS download port for OSV archives (ADR 0018)."""

    def download_to(self, url: str, dest: IO[bytes], *, max_bytes: int) -> tuple[int, str]:
        """Stream `url` into `dest`, returning `(size_bytes, sha256_hex)`."""
        ...

    def close(self) -> None: ...


def osv_ecosystem_url(ecosystem: str) -> str:
    """Return the fixed HTTPS URL for one supported OSV ecosystem archive."""
    if ecosystem not in OSV_ECOSYSTEMS:
        raise OsvSyncError("Unsupported OSV ecosystem.")
    return f"https://{OSV_HOST}/{ecosystem}/all.zip"

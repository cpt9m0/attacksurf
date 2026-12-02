"""Daily offline OSV vulnerability database sync use case (#93, ADR 0018).

Streams each supported ecosystem's `all.zip` without unpacking or parsing it into a staging
directory under `<osv_db_root>/snapshots/`, records its timestamp and SHA-256 in
`snapshot.json`, atomically swaps the relative `current` symlink, keeps the immediately
previous snapshot for any in-flight sandbox runs, prunes older snapshots, and updates
`vuln_sync_state` (`source="osv"`).
"""

import fcntl
import hashlib
import json
import os
import secrets
import shutil
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from attacksurf.domain.osv import (
    OSV_ECOSYSTEMS,
    OSV_MAX_ECOSYSTEM_BYTES,
    OSV_MAX_SNAPSHOT_BYTES,
    OsvDownloadStream,
    OsvEcosystemDigest,
    OsvSnapshotSummary,
    OsvSyncError,
    osv_ecosystem_url,
)
from attacksurf.infra.db.models import VulnSyncState

SNAPSHOTS_DIRNAME = "snapshots"
CURRENT_SYMLINK = "current"
SCALIBR_DIRNAME = "osv-scalibr"
SNAPSHOT_METADATA_FILE = "snapshot.json"
SNAPSHOT_SCHEMA_VERSION = 1
_STAGING_PREFIX = ".staging-"
_SNAPSHOT_REL_PARTS = 2
_SYNC_LOCK_FILE = ".sync.lock"


@contextmanager
def _exclusive_sync_lock(root: Path) -> Iterator[None]:
    """Serialize snapshot download, activation, and pruning across worker processes.

    Two overlapping `passive.osv_sync` runs would otherwise each prune against their own view of
    the previous snapshot and could delete the snapshot the other one just activated.
    """
    try:
        lock_fd = os.open(root / _SYNC_LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o644)
    except OSError as exc:
        raise OsvSyncError("OSV snapshot directory is not writable.") from exc
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise OsvSyncError("Another OSV snapshot sync is already running.") from exc
        yield
    finally:
        os.close(lock_fd)


def _compute_snapshot_sha256(digests: Sequence[OsvEcosystemDigest]) -> str:
    canonical = [
        {"ecosystem": d.ecosystem, "sha256": d.sha256, "size_bytes": d.size_bytes}
        for d in sorted(digests, key=lambda item: item.ecosystem)
    ]
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o755)


def _current_target_name(root: Path) -> str | None:
    link = root / CURRENT_SYMLINK
    if not link.is_symlink():
        return None
    target = os.readlink(link)
    parts = Path(target).parts
    if len(parts) == _SNAPSHOT_REL_PARTS and parts[0] == SNAPSHOTS_DIRNAME:
        return parts[1]
    return None


def _atomic_swap_current(root: Path, snapshot_id: str) -> None:
    target = f"{SNAPSHOTS_DIRNAME}/{snapshot_id}"
    tmp_link = root / f".{CURRENT_SYMLINK}.tmp.{secrets.token_hex(6)}"
    try:
        os.symlink(target, tmp_link)
        os.replace(tmp_link, root / CURRENT_SYMLINK)
    except OSError as exc:
        tmp_link.unlink(missing_ok=True)
        raise OsvSyncError("Failed to activate OSV snapshot.") from exc


def _prune_old_snapshots(snapshots_dir: Path, *, keep_names: set[str], keep_previous: int) -> None:
    """Keep active and immediately previous snapshots so in-flight sandboxes finish cleanly."""
    candidates: list[Path] = []
    for entry in sorted(snapshots_dir.iterdir(), key=lambda p: p.name, reverse=True):
        if entry.name.startswith(_STAGING_PREFIX):
            shutil.rmtree(entry, ignore_errors=True)
            continue
        if not entry.is_dir() or entry.is_symlink():
            continue
        if entry.name in keep_names:
            continue
        candidates.append(entry)
    for stale in candidates[keep_previous:]:
        shutil.rmtree(stale, ignore_errors=True)


def _record_osv_sync_state(
    session: Session,
    *,
    now: datetime,
    snapshot_sha256: str,
    ecosystem_count: int,
) -> None:
    stmt = pg_insert(VulnSyncState).values(
        source="osv",
        last_synced_at=now,
        cursor_timestamp=now,
        cursor_tag=snapshot_sha256,
        records_processed=ecosystem_count,
        created_at=now,
        updated_at=now,
    )
    stmt = stmt.on_conflict_do_update(
        index_elements=[VulnSyncState.source],
        set_={
            "last_synced_at": now,
            "cursor_timestamp": now,
            "cursor_tag": snapshot_sha256,
            "records_processed": ecosystem_count,
            "updated_at": now,
        },
    )
    session.execute(stmt)


def _download_ecosystems(
    client: OsvDownloadStream,
    scalibr_dir: Path,
    ecosystems: Sequence[str],
    *,
    max_ecosystem_bytes: int,
    max_snapshot_bytes: int,
) -> tuple[list[OsvEcosystemDigest], int]:
    digests: list[OsvEcosystemDigest] = []
    total_bytes = 0
    for eco in ecosystems:
        remaining = max_snapshot_bytes - total_bytes
        if remaining <= 0:
            raise OsvSyncError("OSV snapshot exceeded the total size cap.")
        eco_dir = scalibr_dir / eco
        _ensure_dir(eco_dir)
        zip_path = eco_dir / "all.zip"
        per_file_cap = min(max_ecosystem_bytes, remaining)
        url = osv_ecosystem_url(eco)
        with zip_path.open("wb") as handle:
            size_bytes, sha256_hex = client.download_to(url, handle, max_bytes=per_file_cap)
        zip_path.chmod(0o644)
        total_bytes += size_bytes
        digests.append(OsvEcosystemDigest(ecosystem=eco, sha256=sha256_hex, size_bytes=size_bytes))
    return digests, total_bytes


def sync_osv_database(
    session: Session,
    client: OsvDownloadStream,
    *,
    root: Path,
    now: datetime | None = None,
    ecosystems: Sequence[str] = OSV_ECOSYSTEMS,
    max_ecosystem_bytes: int = OSV_MAX_ECOSYSTEM_BYTES,
    max_snapshot_bytes: int = OSV_MAX_SNAPSHOT_BYTES,
    keep_previous: int = 1,
) -> OsvSnapshotSummary:
    """Download a complete OSV snapshot, swap it in atomically, and record sync state."""
    if not ecosystems:
        raise OsvSyncError("At least one OSV ecosystem must be synced.")
    ordered_ecosystems = tuple(dict.fromkeys(ecosystems))
    for eco in ordered_ecosystems:
        if eco not in OSV_ECOSYSTEMS:
            raise OsvSyncError("Unsupported OSV ecosystem.")

    current_time = (now or datetime.now(UTC)).astimezone(UTC)
    snapshot_id = f"{current_time.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"

    try:
        _ensure_dir(root)
        snapshots_dir = root / SNAPSHOTS_DIRNAME
        _ensure_dir(snapshots_dir)
    except OSError as exc:
        raise OsvSyncError("OSV snapshot directory is not writable.") from exc

    with _exclusive_sync_lock(root):
        return _sync_locked_snapshot(
            session,
            client,
            root=root,
            snapshots_dir=snapshots_dir,
            current_time=current_time,
            snapshot_id=snapshot_id,
            ordered_ecosystems=ordered_ecosystems,
            max_ecosystem_bytes=max_ecosystem_bytes,
            max_snapshot_bytes=max_snapshot_bytes,
            keep_previous=keep_previous,
        )


def _sync_locked_snapshot(
    session: Session,
    client: OsvDownloadStream,
    *,
    root: Path,
    snapshots_dir: Path,
    current_time: datetime,
    snapshot_id: str,
    ordered_ecosystems: Sequence[str],
    max_ecosystem_bytes: int,
    max_snapshot_bytes: int,
    keep_previous: int,
) -> OsvSnapshotSummary:
    """Download, activate, prune, and record one snapshot while holding the sync lock."""
    previous_name = _current_target_name(root)
    staging_dir = snapshots_dir / f"{_STAGING_PREFIX}{snapshot_id}"
    final_dir = snapshots_dir / snapshot_id

    try:
        scalibr_dir = staging_dir / SCALIBR_DIRNAME
        _ensure_dir(staging_dir)
        _ensure_dir(scalibr_dir)
        digests, total_bytes = _download_ecosystems(
            client,
            scalibr_dir,
            ordered_ecosystems,
            max_ecosystem_bytes=max_ecosystem_bytes,
            max_snapshot_bytes=max_snapshot_bytes,
        )
        snapshot_sha256 = _compute_snapshot_sha256(digests)
        metadata = {
            "version": SNAPSHOT_SCHEMA_VERSION,
            "snapshot_id": snapshot_id,
            "synced_at": current_time.isoformat(),
            "sha256": snapshot_sha256,
            "total_bytes": total_bytes,
            "ecosystems": {
                d.ecosystem: {"sha256": d.sha256, "size_bytes": d.size_bytes} for d in digests
            },
        }
        meta_path = staging_dir / SNAPSHOT_METADATA_FILE
        meta_path.write_text(
            json.dumps(metadata, sort_keys=True, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        meta_path.chmod(0o644)
        os.replace(staging_dir, final_dir)
        _atomic_swap_current(root, snapshot_id)
    except OsvSyncError:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise
    except OSError as exc:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise OsvSyncError("Failed to write OSV snapshot.") from exc

    keep_names = {snapshot_id}
    if previous_name and keep_previous > 0:
        keep_names.add(previous_name)
    _prune_old_snapshots(
        snapshots_dir,
        keep_names=keep_names,
        keep_previous=max(0, keep_previous - (1 if previous_name else 0)),
    )
    _record_osv_sync_state(
        session,
        now=current_time,
        snapshot_sha256=snapshot_sha256,
        ecosystem_count=len(digests),
    )
    session.commit()
    return OsvSnapshotSummary(
        snapshot_id=snapshot_id,
        synced_at=current_time,
        sha256=snapshot_sha256,
        total_bytes=total_bytes,
        ecosystems=tuple(digests),
    )

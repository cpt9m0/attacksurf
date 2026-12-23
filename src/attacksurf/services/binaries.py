"""Binary sources (#101): an uploaded executable or mobile app becomes a binary asset named by
its SHA-256, an artifact and a queued static-analysis scan. Never run, never parsed here."""

import hashlib
from collections.abc import Mapping
from datetime import timedelta
from typing import IO, Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from attacksurf.domain.artifacts import (
    SNIFF_BYTES,
    ArtifactKind,
    ArtifactPolicy,
    ArtifactStore,
    ArtifactTooLarge,
    UnsupportedArtifactFormat,
    sniff_binary,
)
from attacksurf.domain.assets import (
    BINARY_PREFIX,
    AssetNotFound,
    AssetSource,
    AssetType,
    InvalidAssetValue,
)
from attacksurf.domain.jobs import TaskQueue, WorkflowQueue
from attacksurf.domain.scans import (
    ScanAlreadyActive,
    ScanError,
    ScanNotQueued,
    ScanRateLimited,
    ScanStatus,
    ScanTrigger,
)
from attacksurf.infra.db.models import Artifact, Asset, Org, Scan
from attacksurf.infra.db.tenancy import scoped
from attacksurf.scanners.profiles import BINARY_STATIC_PROFILE
from attacksurf.services.artifacts import check_quota
from attacksurf.services.assets import record_asset
from attacksurf.services.audit import audit
from attacksurf.services.scans import fail_scan
from attacksurf.services.uploads import (
    AnalysisRequest,
    AssetUpload,
    display_name,
    enqueue_analysis_workflow,
    store_and_queue_analysis,
)

BINARY_SCAN_TASK = "analysis.binary_static"
BINARY_SCANNER = "binary.native"
BINARY_SCANNERS = ("binary.native", "binary.secrets")
MOBILE_BINARY_SCANNERS = (
    "binary.native",
    "binary.secrets",
    "binary.android",
    "binary.android.sdks",
    "binary.ios",
)
_BINARY_SCAN = AnalysisRequest(
    ArtifactKind.BINARY,
    BINARY_STATIC_PROFILE,
    BINARY_SCAN_TASK,
    "binary.uploaded",
    scanners=BINARY_SCANNERS,
    pipeline=True,
)
_MOBILE_BINARY_SCAN = AnalysisRequest(
    ArtifactKind.BINARY,
    BINARY_STATIC_PROFILE,
    BINARY_SCAN_TASK,
    "binary.uploaded",
    scanners=MOBILE_BINARY_SCANNERS,
    pipeline=True,
)
_ACTIVE = (ScanStatus.QUEUED, ScanStatus.RUNNING)
_CHUNK = 1024 * 1024


def upload_binary(
    session: Session,
    store: ArtifactStore,
    policy: ArtifactPolicy,
    queue: WorkflowQueue,
    *,
    org_id: UUID,
    filename: str,
    source: IO[bytes],
    actor_id: UUID | None,
    previous_asset_id: UUID | None = None,
) -> AssetUpload:
    """Store an uploaded binary under the asset `sha256:<digest>` and queue its static scan.

    `source` must be seekable: it is read twice, in chunks (hash, then store). Only its leading
    bytes are interpreted here, as a hint; the sandbox detects the real format
    (`sandbox_tools.detect`). The same bytes uploaded again reuse the asset, which then shows
    the latest file name, and add an artifact and a scan. When `previous_asset_id` is supplied,
    it must belong to the same org, the uploaded bytes must have a different SHA-256, and the
    new asset records the predecessor ID and inherits its tags when it has none.
    Raises `AssetNotFound`, `InvalidAssetValue`, `UnsupportedArtifactFormat`, `ArtifactTooLarge`,
    and `ArtifactQuotaExceeded` before anything is written, and what `store_and_queue_analysis`
    raises: a failure there (storage down, or a concurrent upload that took the last of the quota)
    leaves the asset in place.
    """
    previous_value: str | None = None
    previous_tags: list[str] = []
    if previous_asset_id is not None:
        previous = session.scalars(
            scoped(Asset, org_id).where(
                Asset.id == previous_asset_id,
                Asset.type == AssetType.BINARY,
                Asset.parent_id.is_(None),
            )
        ).one_or_none()
        if previous is None:
            raise AssetNotFound("Binary not found.")
        previous_value = previous.value
        previous_tags = list(previous.tags)

    hint = sniff_binary(source.read(SNIFF_BYTES))
    if hint is None:
        raise UnsupportedArtifactFormat(
            "Upload an ELF, PE or Mach-O executable, an Android .apk or an iOS .ipa."
        )
    source.seek(0)
    sha256, sha1, md5, size_bytes = _hash_stream(source, policy.max_bytes)
    source.seek(0)
    value = BINARY_PREFIX + sha256
    if previous_value is not None and value == previous_value:
        raise InvalidAssetValue(
            "This file has the same SHA-256 as the current binary. Use Rescan to analyze it again."
        )

    check_quota(session, policy, org_id, size_bytes)  # before the asset: a refusal leaves none
    asset = record_asset(session, org_id, AssetType.BINARY, value, source=AssetSource.USER)
    existing_upload = asset.details.get("upload") if isinstance(asset.details, Mapping) else None
    upload: dict[str, Any] = {"filename": display_name(filename), "format_hint": hint}
    audit_details: dict[str, Any] = {"format_hint": hint}
    if previous_asset_id is not None:
        upload["previous_asset_id"] = str(previous_asset_id)
        audit_details["previous_asset_id"] = str(previous_asset_id)
    elif isinstance(existing_upload, Mapping):
        existing_prev = existing_upload.get("previous_asset_id")
        if isinstance(existing_prev, str) and existing_prev.strip():
            upload["previous_asset_id"] = existing_prev
    if previous_tags and not asset.tags:
        asset.tags = previous_tags
    asset.details = {
        **asset.details,
        "upload": upload,
        "hashes": {"sha256": sha256, "sha1": sha1, "md5": md5},
    }
    asset_id = asset.id
    session.commit()  # `store_artifact` holds no transaction while it streams
    request = _MOBILE_BINARY_SCAN if hint == "zip" else _BINARY_SCAN
    artifact_id, scan_id = store_and_queue_analysis(
        session,
        store,
        policy,
        queue,
        request,
        org_id=org_id,
        asset_id=asset_id,
        source=source,
        actor_id=actor_id,
        expected_sha256=sha256,
        audit_details=audit_details,
    )
    return AssetUpload(asset_id, value, artifact_id, scan_id)


def start_binary_rescan(
    session: Session,
    queue: TaskQueue | WorkflowQueue,
    *,
    org_id: UUID,
    asset_id: UUID,
    actor_id: UUID | None,
    max_starts_per_hour: int | None = None,
) -> Scan:
    """Queue a fresh `binary_static` scan of the binary's latest stored artifact and commit.

    Mirrors `services.repos.start_repo_rescan`: locks `Org` then `Asset` to prevent deadlocks
    with concurrent uploads, rejects archived binaries and missing live artifacts, enforces the
    per-org hourly quota on `binary_static`, audits `binary.rescan_requested`, and publishes the
    workflow after commit.
    """
    session.execute(select(Org.id).where(Org.id == org_id).with_for_update())
    asset = session.scalars(
        scoped(Asset, org_id).where(Asset.id == asset_id).with_for_update(),
        execution_options={"populate_existing": True},
    ).one_or_none()
    if asset is None or asset.type is not AssetType.BINARY or asset.parent_id is not None:
        raise AssetNotFound("Binary not found.")
    if not asset.is_active:
        raise ScanError("Archived binaries are not scanned.")
    active = session.scalars(
        scoped(Scan, org_id)
        .where(Scan.root_asset_id == asset.id, Scan.status.in_(_ACTIVE))
        .order_by(Scan.created_at, Scan.id)
    ).first()
    if active is not None:
        raise ScanAlreadyActive(active.id)
    artifact = session.scalars(
        scoped(Artifact, org_id)
        .where(
            Artifact.asset_id == asset.id,
            Artifact.kind == ArtifactKind.BINARY,
            Artifact.deleted_at.is_(None),
        )
        .order_by(Artifact.created_at.desc(), Artifact.id.desc())
    ).first()
    if artifact is None:
        raise ScanError("No stored artifact to rescan; upload the binary again.")
    if max_starts_per_hour is not None:
        recent = (
            session.scalar(
                scoped(Scan, org_id)
                .where(
                    Scan.profile == BINARY_STATIC_PROFILE,
                    Scan.created_at > func.now() - timedelta(hours=1),
                )
                .with_only_columns(func.count())
            )
            or 0
        )
        if recent >= max_starts_per_hour:
            raise ScanRateLimited("Too many scans started recently. Try again later.")

    request = _MOBILE_BINARY_SCAN if _is_mobile_binary(asset.details) else _BINARY_SCAN
    scan = Scan(
        org_id=org_id,
        root_asset_id=asset.id,
        profile=BINARY_STATIC_PROFILE,
        status=ScanStatus.QUEUED,
        triggered_by=ScanTrigger.USER,
        stats={"revision": artifact.sha256, "artifact_id": str(artifact.id)},
    )
    session.add(scan)
    session.flush()
    scan_id = scan.id
    audit(
        session,
        org_id,
        "binary.rescan_requested",
        actor_id=actor_id,
        target_type="scan",
        target_id=str(scan_id),
        details={"asset_id": str(asset.id), "artifact_id": str(artifact.id)},
    )
    try:
        enqueue_analysis_workflow(
            session, queue, request, org_id=org_id, scan_id=scan_id, asset_id=asset.id
        )
    except Exception as exc:
        session.rollback()
        fail_scan(session, org_id, scan_id)
        raise ScanNotQueued("The scan could not be queued. Try again in a moment.") from exc
    return scan


def _is_mobile_binary(details: object) -> bool:
    if not isinstance(details, Mapping):
        return False
    upload = details.get("upload")
    if isinstance(upload, Mapping) and upload.get("format_hint") == "zip":
        return True
    binary = details.get("binary")
    if isinstance(binary, Mapping) and binary.get("format") in {"apk", "ipa"}:
        return True
    return isinstance(details.get("android"), Mapping) or isinstance(details.get("ios"), Mapping)


def _hash_stream(source: IO[bytes], max_bytes: int) -> tuple[str, str, str, int]:
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1(usedforsecurity=False)
    md5 = hashlib.md5(usedforsecurity=False)
    size = 0
    while chunk := source.read(_CHUNK):
        size += len(chunk)
        if size > max_bytes:
            raise ArtifactTooLarge("The artifact is larger than the allowed size.")
        sha256.update(chunk)
        sha1.update(chunk)
        md5.update(chunk)
    return sha256.hexdigest(), sha1.hexdigest(), md5.hexdigest(), size

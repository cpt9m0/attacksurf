"""Codebase sources (#87): an uploaded archive becomes a repo asset, an artifact and a scan."""

from datetime import timedelta
from typing import IO, cast
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from attacksurf.domain.artifacts import (
    SNIFF_BYTES,
    ArtifactKind,
    ArtifactPolicy,
    ArtifactStore,
    UnsupportedArtifactFormat,
    sniff_archive,
)
from attacksurf.domain.assets import AssetNotFound, AssetSource, AssetType, upload_repo_value
from attacksurf.domain.jobs import JobTask, PipelineQueue, TaskQueue, WorkflowQueue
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
from attacksurf.scanners.profiles import CODE_PROFILE
from attacksurf.services import jobs
from attacksurf.services.assets import record_asset
from attacksurf.services.audit import audit
from attacksurf.services.scans import fail_scan
from attacksurf.services.uploads import (
    AnalysisRequest,
    AssetUpload,
    display_name,
    store_and_queue_analysis,
)

CODE_SCAN_TASK = "analysis.code_scan"
CODE_SCANNER = "code.secrets"
_CODE_SCAN = AnalysisRequest(
    ArtifactKind.REPO,
    CODE_PROFILE,
    CODE_SCAN_TASK,
    "repo.archive_uploaded",
    scanner=CODE_SCANNER,
    pipeline=True,
)
_ACTIVE = (ScanStatus.QUEUED, ScanStatus.RUNNING)


def upload_repo_archive(
    session: Session,
    store: ArtifactStore,
    policy: ArtifactPolicy,
    queue: WorkflowQueue,
    *,
    org_id: UUID,
    filename: str,
    source: IO[bytes],
    actor_id: UUID | None,
) -> AssetUpload:
    """Store an uploaded archive under the repo asset `upload/<name>` and queue its code scan.

    `source` must be seekable. Only its leading bytes are looked at here; the archive is never
    opened outside the sandbox (ADR 0017). Uploading the same name again adds an artifact and a
    scan to the same asset. The scan records the archive's SHA-256 as its revision.
    Raises `UnsupportedArtifactFormat` and what `store_and_queue_analysis` raises. An upload
    that fails in storage (too large, quota) leaves its asset in place, without an artifact:
    deleting it could take a concurrent upload of the same name with it.
    """
    head = source.read(SNIFF_BYTES)
    source.seek(0)
    if sniff_archive(head) is None:
        raise UnsupportedArtifactFormat("Upload a .zip, .tar, .tar.gz, .tar.bz2 or .tar.xz file.")
    value = upload_repo_value(filename)
    asset = record_asset(session, org_id, AssetType.REPO, value, source=AssetSource.USER)
    asset.details = {**asset.details, "upload": {"filename": display_name(filename)}}
    asset_id = asset.id
    session.commit()  # `store_artifact` holds no transaction while it streams
    artifact_id, scan_id = store_and_queue_analysis(
        session,
        store,
        policy,
        queue,
        _CODE_SCAN,
        org_id=org_id,
        asset_id=asset_id,
        source=source,
        actor_id=actor_id,
    )
    return AssetUpload(asset_id, value, artifact_id, scan_id)


def start_repo_rescan(
    session: Session,
    queue: TaskQueue | WorkflowQueue,
    *,
    org_id: UUID,
    asset_id: UUID,
    actor_id: UUID | None,
    max_starts_per_hour: int | None = None,
) -> Scan:
    """Queue a fresh `code` scan of the repository's latest stored snapshot and commit.

    Only a live artifact can be re-analyzed: the archive is never re-fetched here (ADR 0017), so
    a snapshot removed by retention means the org must upload it again. The repo row is locked
    first, the scan-then-job order of ADR 0021 is untouched, and the hourly quota is the same
    setting scans use so a stuck button cannot flood the sandbox queue.
    Raises `AssetNotFound` (missing or foreign repo), `ScanAlreadyActive` (one is queued or
    running), `ScanRateLimited`, `ScanError` (archived or no snapshot) and `ScanNotQueued`
    (the broker refused; the scan is already marked failed).
    """
    # Same lock order as `services.artifacts.store_artifact` (org, then the asset row): taking the
    # asset lock first here deadlocks with an upload of another snapshot for the same repo.
    session.execute(select(Org.id).where(Org.id == org_id).with_for_update())
    asset = session.scalars(
        scoped(Asset, org_id).where(Asset.id == asset_id).with_for_update(),
        execution_options={"populate_existing": True},  # a committed archive must not be missed
    ).one_or_none()
    if asset is None or asset.type is not AssetType.REPO or asset.parent_id is not None:
        raise AssetNotFound("Repository not found.")
    if not asset.is_active:
        raise ScanError("Archived repositories are not scanned.")
    # Two uploads of the same filename legitimately leave two active scans, so pick one rather
    # than demanding uniqueness (`one_or_none` would raise `MultipleResultsFound`).
    active = session.scalars(
        scoped(Scan, org_id)
        .where(
            Scan.root_asset_id == asset.id,
            Scan.status.in_(_ACTIVE),
        )
        .order_by(Scan.created_at, Scan.id)
    ).first()
    if active is not None:
        raise ScanAlreadyActive(active.id)
    artifact = session.scalars(
        scoped(Artifact, org_id)
        .where(Artifact.asset_id == asset.id, Artifact.deleted_at.is_(None))
        .order_by(Artifact.created_at.desc(), Artifact.id.desc())
    ).first()
    if artifact is None:
        raise ScanError("No stored snapshot to rescan; upload the archive again.")
    if max_starts_per_hour is not None:
        recent = (
            session.scalar(
                scoped(Scan, org_id)
                .where(
                    Scan.profile == CODE_PROFILE,
                    Scan.created_at > func.now() - timedelta(hours=1),
                )
                .with_only_columns(func.count())
            )
            or 0
        )
        if recent >= max_starts_per_hour:
            raise ScanRateLimited("Too many scans started recently. Try again later.")

    scan = Scan(
        org_id=org_id,
        root_asset_id=asset.id,
        profile=CODE_PROFILE,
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
        "repo.rescan_requested",
        actor_id=actor_id,
        target_type="scan",
        target_id=str(scan_id),
        details={"asset_id": str(asset.id), "artifact_id": str(artifact.id)},
    )
    if not callable(getattr(queue, "enqueue_workflow", None)):
        session.rollback()
        raise ScanNotQueued("The scan could not be queued. Try again in a moment.")
    analysis_job = jobs.record_job(
        session,
        org_id=org_id,
        scan_id=scan_id,
        stage="analysis",
        scanner=_CODE_SCAN.scanner,
        asset_id=asset.id,
    )
    diff_job = jobs.record_job(session, org_id=org_id, scan_id=scan_id, stage="diff")
    finalize_job = jobs.record_job(session, org_id=org_id, scan_id=scan_id, stage="finalize")
    error_job = jobs.record_job(session, org_id=org_id, scan_id=scan_id, stage="failure")
    try:
        jobs.enqueue_workflow(
            session,
            cast(PipelineQueue, queue),
            (),
            (
                JobTask(CODE_SCAN_TASK, org_id, analysis_job.id),
                JobTask("passive.diff", org_id, diff_job.id),
                JobTask("passive.finalize", org_id, finalize_job.id),
            ),
            JobTask("passive.fail_scan", org_id, error_job.id),
        )
    except Exception as exc:
        session.rollback()
        fail_scan(session, org_id, scan_id)  # a no-op if the batch never committed
        raise ScanNotQueued("The scan could not be queued. Try again in a moment.") from exc
    return scan

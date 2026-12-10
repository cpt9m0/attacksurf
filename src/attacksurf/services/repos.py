"""Codebase sources (#87, #88): uploaded archives and public git repository URLs."""

from dataclasses import dataclass
from datetime import timedelta
from typing import IO
from uuid import UUID

import structlog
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
from attacksurf.domain.assets import (
    AssetNotFound,
    AssetSource,
    AssetType,
    InvalidAssetValue,
    is_fetched_repository,
    upload_repo_value,
)
from attacksurf.domain.git_fetch import (
    ALLOWED_GIT_HOSTS,
    parse_repo_url,
    validate_git_ref,
)
from attacksurf.domain.ids import uuid7
from attacksurf.domain.jobs import JobTask, TaskQueue, WorkflowQueue
from attacksurf.domain.scans import (
    ScanAlreadyActive,
    ScanError,
    ScanNotQueued,
    ScanRateLimited,
    ScanStatus,
    ScanTrigger,
)
from attacksurf.domain.scope import ScopeError, check_public_hostname
from attacksurf.infra import public_suffix
from attacksurf.infra.db.models import Artifact, Asset, Job, Org, Scan
from attacksurf.infra.db.tenancy import scoped
from attacksurf.scanners.profiles import CODE_PROFILE
from attacksurf.services import jobs, verifications
from attacksurf.services.assets import record_asset
from attacksurf.services.audit import audit
from attacksurf.services.github_app import is_repo_verified_by_installation
from attacksurf.services.scans import fail_scan
from attacksurf.services.uploads import (
    AnalysisRequest,
    AssetUpload,
    display_name,
    enqueue_analysis_workflow,
    store_and_queue_analysis,
)

log = structlog.get_logger(__name__)

CODE_SCAN_TASK = "analysis.code_scan"
CODE_SCANNERS = ("code.secrets", "code.config", "code.deps", "code.sast")
REPO_FETCH_TASK = "fetch.repository"
_CODE_SCAN = AnalysisRequest(
    ArtifactKind.REPO,
    CODE_PROFILE,
    CODE_SCAN_TASK,
    "repo.archive_uploaded",
    scanners=CODE_SCANNERS,
    pipeline=True,
)
_ACTIVE = (ScanStatus.QUEUED, ScanStatus.RUNNING)


@dataclass(frozen=True)
class RepoUrlAdded:
    asset_id: UUID
    asset_value: str
    scan_id: UUID
    job_id: UUID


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


def add_repo_url(
    session: Session,
    queue: TaskQueue,
    *,
    org_id: UUID,
    raw_url: str,
    ref: str | None = None,
    actor_id: UUID | None,
) -> RepoUrlAdded:
    """Register a public HTTPS repository (`host/path`) and queue `fetch.repository` (#88).

    Enforces ADR 0017: HTTPS only, no credentials, exact-match allowlisted forge (`github.com`
    or `gitlab.com`), validated public hostname, and strict path segments. The stored asset value
    is `host/path` (never a URL); the fetch worker rebuilds smart-HTTP URLs from it.
    Commits the asset, scan, audit log and queued job before publishing to the `fetch` queue.
    """
    target = parse_repo_url(raw_url)
    try:
        host = check_public_hostname(target.host, public_suffix.classify(target.host))
    except ScopeError as exc:
        raise InvalidAssetValue(str(exc)) from None
    if host not in ALLOWED_GIT_HOSTS:
        raise InvalidAssetValue(
            "Only public github.com and gitlab.com HTTPS repository URLs are supported."
        )
    clean_ref = validate_git_ref(ref)

    asset = record_asset(session, org_id, AssetType.REPO, target.canonical, source=AssetSource.USER)
    existing_repo = asset.details.get("repo") if isinstance(asset.details, dict) else None
    repo_meta = dict(existing_repo) if isinstance(existing_repo, dict) else {}
    repo_meta.update({"source": "url", "host": target.host, "path": target.path})
    if clean_ref is not None:
        repo_meta["ref"] = clean_ref
    asset.details = {**(asset.details or {}), "repo": repo_meta}
    session.flush()
    asset_id = asset.id
    if not is_repo_verified_by_installation(session, org_id, asset_id):
        verifications.ensure_repo_verification(session, org_id, asset_id)

    scan, job = record_repo_fetch(session, asset, ref=clean_ref, trigger=ScanTrigger.USER)
    scan_id, job_id = scan.id, job.id
    audit_details: dict[str, object] = {
        "value": target.canonical,
        "scan_id": str(scan_id),
    }
    if clean_ref is not None:
        audit_details["ref"] = clean_ref
    audit(
        session,
        org_id,
        "repo.url_added",
        actor_id=actor_id,
        target_type="asset",
        target_id=str(asset_id),
        details=audit_details,
    )
    session.commit()
    try:
        queue.enqueue(REPO_FETCH_TASK, org_id=org_id, job_id=job_id)
    except Exception as exc:
        jobs.mark_job_failed(session, org_id, job_id, exc)
        log.warning(
            "repo fetch not queued",
            org_id=str(org_id),
            scan_id=str(scan_id),
            error=type(exc).__name__,
        )
        fail_scan(session, org_id, scan_id)
        raise ScanNotQueued(
            "The repository fetch could not be queued. Try again in a moment."
        ) from exc
    return RepoUrlAdded(
        asset_id=asset_id,
        asset_value=target.canonical,
        scan_id=scan_id,
        job_id=job_id,
    )


def record_repo_fetch(
    session: Session, asset: Asset, *, ref: str | None, trigger: ScanTrigger
) -> tuple[Scan, Job]:
    """Record a scan and its initial fetch job without committing or publishing."""
    fetch_stats = {"source": "github" if trigger is ScanTrigger.WEBHOOK else "url"}
    if ref is not None:
        fetch_stats["ref"] = ref
    scan = Scan(
        id=uuid7(),
        org_id=asset.org_id,
        root_asset_id=asset.id,
        profile=CODE_PROFILE,
        status=ScanStatus.QUEUED,
        triggered_by=trigger,
        stats={"repo_fetch": fetch_stats},
    )
    session.add(scan)
    session.flush()
    job = jobs.record_job(
        session, org_id=asset.org_id, scan_id=scan.id, stage="fetch", asset_id=asset.id
    )
    return scan, job


def authorize_fetched_repo_analysis(scan: Scan, *, artifact_id: UUID, commit_sha: str) -> None:
    """Bind analysis authorization to the check's artifact and revision."""
    scan.stats = {
        **(scan.stats or {}),
        "repo_analysis": {"artifact_id": str(artifact_id), "commit_sha": commit_sha},
    }


def enqueue_fetched_repo_analysis(
    session: Session, queue: TaskQueue, scan: Scan, *, before: tuple[JobTask, ...] = ()
) -> bool:
    """Publish the verified-pack workflow or mark the scan failed if publication fails."""
    org_id, scan_id, asset_id = scan.org_id, scan.id, scan.root_asset_id
    try:
        enqueue_analysis_workflow(
            session,
            queue,
            _CODE_SCAN,
            org_id=org_id,
            scan_id=scan_id,
            asset_id=asset_id,
            before=before,
        )
    except Exception:
        session.rollback()
        fail_scan(session, org_id, scan_id)
        log.warning("repository analysis not queued", org_id=str(org_id), scan_id=str(scan_id))
        return False
    return True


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
    running), `ScanRateLimited`, `ScanError` (archived, a fetched Git pack, or no snapshot) and
    `ScanNotQueued` (the broker refused; the scan is already marked failed).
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
    if is_fetched_repository(asset.details):
        # A new fetch must pass the same ownership gate before analysis.
        raise ScanError("Start a new fetch to scan this repository again.")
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
    try:
        enqueue_analysis_workflow(
            session, queue, _CODE_SCAN, org_id=org_id, scan_id=scan_id, asset_id=asset.id
        )
    except Exception as exc:
        session.rollback()
        fail_scan(session, org_id, scan_id)  # a no-op if the batch never committed
        raise ScanNotQueued("The scan could not be queued. Try again in a moment.") from exc
    return scan

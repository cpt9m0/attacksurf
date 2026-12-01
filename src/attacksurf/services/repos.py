"""Codebase sources (#87, #88): uploaded archives and public git repository URLs."""

from dataclasses import dataclass
from typing import IO
from uuid import UUID

import structlog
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
    AssetSource,
    AssetType,
    InvalidAssetValue,
    upload_repo_value,
)
from attacksurf.domain.git_fetch import (
    ALLOWED_GIT_HOSTS,
    parse_repo_url,
    validate_git_ref,
)
from attacksurf.domain.ids import uuid7
from attacksurf.domain.jobs import TaskQueue, WorkflowQueue
from attacksurf.domain.scans import ScanNotQueued, ScanStatus, ScanTrigger
from attacksurf.domain.scope import ScopeError, check_public_hostname
from attacksurf.infra import public_suffix
from attacksurf.infra.db.models import Scan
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

log = structlog.get_logger(__name__)

CODE_SCAN_TASK = "analysis.code_scan"
CODE_SCANNER = "code.secrets"
CODE_SCANNERS = ("code.secrets", "code.config")
REPO_FETCH_TASK = "fetch.repository"
_CODE_SCAN = AnalysisRequest(
    ArtifactKind.REPO,
    CODE_PROFILE,
    CODE_SCAN_TASK,
    "repo.archive_uploaded",
    scanner=CODE_SCANNER,
    scanners=CODE_SCANNERS,
    pipeline=True,
)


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

    scan_id = uuid7()
    fetch_stats: dict[str, object] = {"source": "url"}
    if clean_ref is not None:
        fetch_stats["ref"] = clean_ref
    scan = Scan(
        id=scan_id,
        org_id=org_id,
        root_asset_id=asset_id,
        profile=CODE_PROFILE,
        status=ScanStatus.QUEUED,
        triggered_by=ScanTrigger.USER,
        stats={"repo_fetch": fetch_stats},
    )
    session.add(scan)
    session.flush()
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
    try:
        job = jobs.create_job(
            session,
            queue,
            org_id=org_id,
            scan_id=scan_id,
            stage="fetch",
            task_name=REPO_FETCH_TASK,
            asset_id=asset_id,
        )
    except Exception as exc:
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
        job_id=job.id,
    )

"""Repository fetch execution (`fetch.repository`, ADR 0017, #88).

Streams smart-HTTP pack bytes directly through encrypted artifact storage so only a complete
fetch produces an `Artifact` row and any cap/timeout/stall removes partial ciphertext.
Records the fetched commit SHA and artifact ID on the scan; ownership proof (#89), GitHub App
installation auth (#91) and git-pack sandbox analysis (#216) plug into these seams.
"""

import io
import queue
import threading
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import IO, cast
from uuid import UUID

import structlog
from sqlalchemy import func
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from attacksurf.domain.artifacts import (
    ArtifactError,
    ArtifactKind,
    ArtifactPolicy,
    ArtifactStorageUnavailable,
    ArtifactStore,
)
from attacksurf.domain.assets import AssetType
from attacksurf.domain.git_fetch import (
    AuthorizationProvider,
    FetchGrant,
    GitFetchError,
    GitFetchResult,
    RepoFetcher,
    RepoFetchGate,
)
from attacksurf.domain.jobs import JobError, JobNotFound, JobTask, TaskQueue, TransientJobError
from attacksurf.domain.scanners import AssetRef
from attacksurf.domain.scans import JobStatus, ScanStatus, ScanTrigger
from attacksurf.domain.scope import ScopeError, ScopePolicyError
from attacksurf.infra.db.models import Artifact, Asset, Job, Scan
from attacksurf.infra.db.tenancy import get_scoped, scoped
from attacksurf.services import jobs, repos, scans
from attacksurf.services.artifacts import check_quota, delete_artifact, store_artifact
from attacksurf.services.audit import audit
from attacksurf.services.github_app import is_repo_verified_by_installation
from attacksurf.services.scans import TERMINAL

log = structlog.get_logger(__name__)

_BRIDGE_QUEUE_CHUNKS = 8
_BRIDGE_POLL_SECONDS = 0.05
_THREAD_JOIN_SECONDS = 5.0


@dataclass(frozen=True)
class FetchRecord:
    """Summary of one completed repository fetch."""

    artifact_id: UUID
    commit_sha: str
    resolved_ref: str
    size_bytes: int


@dataclass(frozen=True)
class _PreparedFetch:
    org_id: UUID
    job_id: UUID
    scan_id: UUID | None
    asset_id: UUID
    asset_ref: AssetRef
    requested_ref: str | None
    is_verify_only: bool = False
    requires_installation: bool = False


class _StreamAborted(Exception):
    """Internal signal to stop the producer thread when storage aborts."""


class _PackStreamBridge(io.RawIOBase):
    """Bounded push-to-pull bridge from dulwich's `pack_data` callback to `ArtifactStore.put`."""

    def __init__(self) -> None:
        self._queue: queue.Queue[bytes | BaseException | None] = queue.Queue(
            maxsize=_BRIDGE_QUEUE_CHUNKS
        )
        self._buffer = bytearray()
        self._eof = False
        self._aborted = threading.Event()
        self._abort_exc: BaseException | None = None

    def readable(self) -> bool:
        return True

    def write_chunk(self, chunk: bytes) -> int:
        if not chunk:
            return 0
        while not self._aborted.is_set():
            try:
                self._queue.put(chunk, timeout=_BRIDGE_POLL_SECONDS)
            except queue.Full:
                continue
            return len(chunk)
        raise self._abort_exc or _StreamAborted()

    def finish_ok(self) -> None:
        while not self._aborted.is_set():
            try:
                self._queue.put(None, timeout=_BRIDGE_POLL_SECONDS)
            except queue.Full:
                continue
            return

    def finish_error(self, exc: BaseException) -> None:
        while not self._aborted.is_set():
            try:
                self._queue.put(exc, timeout=_BRIDGE_POLL_SECONDS)
                return
            except queue.Full:
                with suppress(queue.Empty):
                    self._queue.get_nowait()

    def abort(self, exc: BaseException | None = None) -> None:
        if exc is not None and self._abort_exc is None:
            self._abort_exc = exc
        self._aborted.set()
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        while not self._eof and (size < 0 or len(self._buffer) < size):
            item = self._queue.get()
            if item is None:
                self._eof = True
                break
            if isinstance(item, BaseException):
                raise item
            self._buffer.extend(item)
        if size < 0 or size >= len(self._buffer):
            out = bytes(self._buffer)
            self._buffer.clear()
            return out
        out = bytes(self._buffer[:size])
        del self._buffer[:size]
        return out


def run_repo_fetch(
    session: Session,
    org_id: UUID,
    job_id: UUID,
    *,
    gate: RepoFetchGate,
    store: ArtifactStore,
    policy: ArtifactPolicy,
    fetcher: RepoFetcher,
    depth: int,
    timeout_seconds: float,
    retry_allowed: bool,
    authorization_provider: AuthorizationProvider | None = None,
    queue: TaskQueue | None = None,
) -> FetchRecord | None:
    """Fetch one repository over smart HTTP, encrypt it as an `Artifact`, and record its SHA."""
    prepared = _prepare_fetch(session, org_id, job_id)
    if prepared is None:
        return None
    effective_depth = 1 if prepared.is_verify_only else depth

    try:
        # Check quota before opening any outbound network connection.
        check_quota(session, policy, org_id, 1)
    except ArtifactError as exc:
        session.rollback()
        _fail_fetch(session, prepared, exc)
        return None
    session.rollback()

    try:
        authorization = (
            authorization_provider(org_id, prepared.asset_id, prepared.asset_ref)
            if authorization_provider is not None
            else None
        )
        if prepared.requires_installation and authorization is None:
            raise GitFetchError("GitHub App repository access is unavailable.")
        grant = gate.check_fetch(
            prepared.asset_ref,
            authorization=authorization,
            max_body_bytes=policy.max_bytes,
            total_timeout_seconds=timeout_seconds,
        )
    except (ScopeError, ScopePolicyError, JobError) as exc:
        session.rollback()
        _handle_stream_error(session, prepared, exc, retry_allowed=retry_allowed)
        return None

    try:
        artifact, fetched = _stream_fetch_to_store(
            session,
            store,
            policy,
            fetcher,
            grant,
            prepared=prepared,
            depth=effective_depth,
        )
    except Exception as exc:
        session.rollback()
        _handle_stream_error(session, prepared, exc, retry_allowed=retry_allowed)
        return None
    finally:
        grant.transport.close()

    artifact_id = artifact.id
    try:
        return _commit_fetch(
            session,
            store,
            prepared,
            artifact,
            fetched,
            depth=effective_depth,
            queue=queue,
            authenticated=authorization is not None,
        )
    except Exception as exc:
        session.rollback()
        try:
            delete_artifact(
                session,
                store,
                prepared.org_id,
                artifact_id,
                actor_id=None,
                reason="fetch_commit_failed",
            )
        except (ArtifactError, SQLAlchemyError):
            session.rollback()
        _fail_fetch(session, prepared, exc)
        return None


def _handle_stream_error(
    session: Session,
    prepared: _PreparedFetch,
    exc: Exception,
    *,
    retry_allowed: bool,
) -> None:
    if isinstance(exc, TransientJobError):
        if retry_allowed:
            raise exc
        _fail_fetch(
            session,
            prepared,
            GitFetchError(str(exc) or "Repository fetch exhausted its retries."),
        )
        return
    if isinstance(exc, ArtifactStorageUnavailable):
        if retry_allowed and "not configured" not in str(exc).lower():
            raise TransientJobError(
                "Artifact storage is unavailable; the fetch will be retried."
            ) from None
        _fail_fetch(session, prepared, GitFetchError(str(exc)))
        return
    if isinstance(exc, ArtifactError):
        _fail_fetch(session, prepared, GitFetchError(str(exc)))
        return
    _fail_fetch(session, prepared, exc)


def _prepare_fetch(session: Session, org_id: UUID, job_id: UUID) -> _PreparedFetch | None:
    job = get_scoped(session, Job, job_id, org_id)
    if job is None:
        raise JobNotFound(str(job_id))
    if job.scan_id is None:
        return _prepare_verify_fetch(session, org_id, job_id, job)
    # Lock in ADR 0021 order (scan, then job) so cancellation cannot interleave.
    scan = session.scalars(
        scoped(Scan, org_id).where(Scan.id == job.scan_id).with_for_update(),
        execution_options={"populate_existing": True},
    ).one_or_none()
    job = session.scalars(
        scoped(Job, org_id).where(Job.id == job_id).with_for_update(),
        execution_options={"populate_existing": True},
    ).one()
    if scan is None or scan.status in TERMINAL or job.status in jobs.FINISHED:
        session.rollback()
        jobs.mark_job_skipped(session, org_id, job_id, "Scan is no longer running.")
        return None
    asset = _active_repo_asset(session, org_id, job.asset_id)
    if (
        asset is None
        or asset.id != scan.root_asset_id
        or not scans.root_is_active(session, org_id, scan)
    ):
        session.rollback()
        jobs.mark_job_skipped(session, org_id, job_id, "Asset no longer exists.")
        return None

    raw_fetch = (scan.stats or {}).get("repo_fetch")
    raw_ref = raw_fetch.get("ref") if isinstance(raw_fetch, dict) else None
    requested_ref = raw_ref if isinstance(raw_ref, str) and raw_ref else None
    scan_id = scan.id
    asset_id = asset.id
    asset_ref = AssetRef(type=asset.type, value=asset.value)

    requires_installation = scan.triggered_by is ScanTrigger.WEBHOOK
    scan.status = ScanStatus.RUNNING
    if scan.started_at is None:
        scan.started_at = func.now()
    session.commit()
    return _PreparedFetch(
        org_id=org_id,
        job_id=job_id,
        scan_id=scan_id,
        asset_id=asset_id,
        asset_ref=asset_ref,
        requested_ref=requested_ref,
        requires_installation=requires_installation,
    )


def _prepare_verify_fetch(
    session: Session, org_id: UUID, job_id: UUID, job: Job
) -> _PreparedFetch | None:
    if job.stage != "verify":
        session.rollback()
        jobs.mark_job_skipped(session, org_id, job_id, "Scan is no longer running.")
        return None
    job = session.scalars(
        scoped(Job, org_id).where(Job.id == job_id).with_for_update(),
        execution_options={"populate_existing": True},
    ).one()
    if job.status in jobs.FINISHED:
        session.rollback()
        return None
    asset = _active_repo_asset(session, org_id, job.asset_id)
    if asset is None or asset.parent_id is not None:
        session.rollback()
        jobs.mark_job_skipped(session, org_id, job_id, "Asset no longer exists.")
        return None
    asset_id = asset.id
    asset_ref = AssetRef(type=asset.type, value=asset.value)
    session.commit()
    return _PreparedFetch(
        org_id=org_id,
        job_id=job_id,
        scan_id=None,
        asset_id=asset_id,
        asset_ref=asset_ref,
        requested_ref=None,
        is_verify_only=True,
    )


def _active_repo_asset(session: Session, org_id: UUID, asset_id: UUID | None) -> Asset | None:
    if asset_id is None:
        return None
    asset = session.scalars(
        scoped(Asset, org_id).where(Asset.id == asset_id),
        execution_options={"populate_existing": True},
    ).one_or_none()
    if asset is None or asset.type is not AssetType.REPO or not asset.is_active:
        return None
    return asset


def _stream_fetch_to_store(
    session: Session,
    store: ArtifactStore,
    policy: ArtifactPolicy,
    fetcher: RepoFetcher,
    grant: FetchGrant,
    *,
    prepared: _PreparedFetch,
    depth: int,
) -> tuple[Artifact, GitFetchResult]:
    bridge = _PackStreamBridge()
    result_box: list[GitFetchResult] = []

    def _produce() -> None:
        try:
            fetched = fetcher.fetch(
                grant,
                ref=prepared.requested_ref,
                depth=depth,
                write_pack=bridge.write_chunk,
            )
            result_box.append(fetched)
            bridge.finish_ok()
        except _StreamAborted:
            return
        except BaseException as exc:
            bridge.finish_error(exc)

    producer = threading.Thread(target=_produce, name="repo-fetch-stream", daemon=True)
    producer.start()
    try:
        artifact = store_artifact(
            session,
            store,
            policy,
            org_id=prepared.org_id,
            asset_id=prepared.asset_id,
            kind=ArtifactKind.REPO,
            source=cast(IO[bytes], bridge),
            actor_id=None,
        )
    except BaseException as exc:
        bridge.abort(exc)
        grant.transport.close()
        producer.join(timeout=_THREAD_JOIN_SECONDS)
        raise
    producer.join(timeout=_THREAD_JOIN_SECONDS)
    if not result_box:
        with suppress(ArtifactError):
            delete_artifact(
                session,
                store,
                prepared.org_id,
                artifact.id,
                actor_id=None,
                reason="fetch_incomplete",
            )
        raise GitFetchError("Repository fetch did not complete.")
    return artifact, result_box[0]


def _commit_fetch(
    session: Session,
    store: ArtifactStore,
    prepared: _PreparedFetch,
    artifact: Artifact,
    fetched: GitFetchResult,
    *,
    depth: int,
    queue: TaskQueue | None = None,
    authenticated: bool = False,
) -> FetchRecord | None:
    artifact_id = artifact.id
    artifact_sha256 = artifact.sha256
    artifact_size = artifact.size_bytes
    scan: Scan | None = None
    if prepared.scan_id is not None:
        scan = session.scalars(
            scoped(Scan, prepared.org_id).where(Scan.id == prepared.scan_id).with_for_update(),
            execution_options={"populate_existing": True},
        ).one_or_none()
    job = session.scalars(
        scoped(Job, prepared.org_id).where(Job.id == prepared.job_id).with_for_update(),
        execution_options={"populate_existing": True},
    ).one()
    if prepared.scan_id is not None and (
        scan is None
        or scan.status in TERMINAL
        or job.status in jobs.FINISHED
        or not scans.root_is_active(session, prepared.org_id, scan)
    ):
        session.rollback()
        with suppress(ArtifactError):
            delete_artifact(
                session,
                store,
                prepared.org_id,
                artifact_id,
                actor_id=None,
                reason="scan_cancelled",
            )
        jobs.mark_job_skipped(
            session, prepared.org_id, prepared.job_id, "Scan is no longer running."
        )
        return None

    asset = session.scalars(
        scoped(Asset, prepared.org_id).where(Asset.id == prepared.asset_id).with_for_update(),
        execution_options={"populate_existing": True},
    ).one_or_none()
    if asset is None or not asset.is_active or job.status in jobs.FINISHED:
        session.rollback()
        with suppress(ArtifactError):
            delete_artifact(
                session,
                store,
                prepared.org_id,
                artifact_id,
                actor_id=None,
                reason="verification_cancelled",
            )
        jobs.mark_job_skipped(session, prepared.org_id, prepared.job_id, "Asset no longer exists.")
        return None

    needs_verify = _fetched_pack_needs_verification(session, prepared, authenticated)
    if scan is not None:
        _record_fetched_scan_metadata(
            asset,
            scan,
            artifact_id=artifact_id,
            fetched=fetched,
            depth=depth,
            authenticated=authenticated,
        )

    job.status = JobStatus.COMPLETED
    job.error = None
    job.finished_at = func.now()
    verify_job_id: UUID | None = None
    if needs_verify and queue is not None:
        verify_job = jobs.record_job(
            session,
            org_id=prepared.org_id,
            scan_id=prepared.scan_id,
            stage="verify",
            asset_id=prepared.asset_id,
        )
        if prepared.is_verify_only:
            verify_job.parameters = {
                "artifact_id": str(artifact_id),
                "commit_sha": fetched.commit_sha,
                "ref_observed_at": fetched.observed_at.isoformat(),
                "is_default_branch": fetched.is_default_branch,
            }
        else:
            verify_job.parameters = {"analysis_chained": True}
        verify_job_id = verify_job.id
    elif scan is not None and (queue is None or not authenticated):
        scan.status = ScanStatus.COMPLETED
        scan.finished_at = func.now()

    audit(
        session,
        prepared.org_id,
        "repo.fetched",
        actor_id=None,
        target_type="asset",
        target_id=str(prepared.asset_id),
        details={
            "artifact_id": str(artifact_id),
            "scan_id": str(prepared.scan_id) if prepared.scan_id else None,
            "commit_sha": fetched.commit_sha,
            "ref": fetched.resolved_ref,
            "sha256": artifact_sha256,
            "size_bytes": artifact_size,
        },
    )
    if scan is not None and queue is not None and (verify_job_id is not None or authenticated):
        if not _publish_fetched_workflow(
            session,
            store,
            scan,
            queue=queue,
            artifact_id=artifact_id,
            commit_sha=fetched.commit_sha,
            verify_job_id=verify_job_id,
        ):
            return None
    else:
        session.commit()
        if (
            verify_job_id is not None
            and queue is not None
            and not _enqueue_verify_job(
                session,
                store,
                prepared,
                verify_job_id=verify_job_id,
                artifact_id=artifact_id,
                queue=queue,
            )
        ):
            return None
    log.info(
        "repository fetched",
        org_id=str(prepared.org_id),
        scan_id=str(prepared.scan_id) if prepared.scan_id else None,
        artifact_id=str(artifact_id),
        commit_sha=fetched.commit_sha,
        size_bytes=artifact_size,
    )
    return FetchRecord(
        artifact_id=artifact_id,
        commit_sha=fetched.commit_sha,
        resolved_ref=fetched.resolved_ref,
        size_bytes=artifact_size,
    )


def _fetched_pack_needs_verification(
    session: Session, prepared: _PreparedFetch, authenticated: bool
) -> bool:
    verified = is_repo_verified_by_installation(session, prepared.org_id, prepared.asset_id)
    if authenticated and not verified:
        raise GitFetchError("GitHub App repository access is unavailable.")
    return prepared.is_verify_only or not verified


def _publish_fetched_workflow(
    session: Session,
    store: ArtifactStore,
    scan: Scan,
    *,
    queue: TaskQueue,
    artifact_id: UUID,
    commit_sha: str,
    verify_job_id: UUID | None,
) -> bool:
    # Let Celery continue the existing chain on a verification redelivery. Publishing another
    # chain from a completed verify job could strand scans or run multiple jobs on one staging dir.
    org_id = scan.org_id
    before: tuple[JobTask, ...] = ()
    if verify_job_id is not None:
        before = (JobTask("analysis.verify_repo", org_id, verify_job_id),)
    else:
        repos.authorize_fetched_repo_analysis(scan, artifact_id=artifact_id, commit_sha=commit_sha)
    if repos.enqueue_fetched_repo_analysis(session, queue, scan, before=before):
        return True
    with suppress(ArtifactError, SQLAlchemyError):
        delete_artifact(
            session, store, org_id, artifact_id, actor_id=None, reason="analysis_enqueue_failed"
        )
    return False


def _record_fetched_scan_metadata(
    asset: Asset,
    scan: Scan,
    *,
    artifact_id: UUID,
    fetched: GitFetchResult,
    depth: int,
    authenticated: bool,
) -> None:
    existing_repo = asset.details.get("repo") if isinstance(asset.details, dict) else None
    repo_meta = dict(existing_repo) if isinstance(existing_repo, dict) else {}
    repo_meta.update(
        {
            "commit_sha": fetched.commit_sha,
            "ref": fetched.resolved_ref,
            "fetched_at": datetime.now(UTC).isoformat(),
            "history_depth": depth,
        }
    )
    asset.details = {**(asset.details or {}), "repo": repo_meta}
    scan.stats = {
        **({"repo_installation_auth": True} if authenticated else {}),
        **(scan.stats or {}),
        "revision": fetched.commit_sha,
        "commit_sha": fetched.commit_sha,
        "ref": fetched.resolved_ref,
        "artifact_id": str(artifact_id),
        "artifact_format": "git_pack",
        "history_depth": depth,
        "ref_observed_at": fetched.observed_at.isoformat(),
        "is_default_branch": fetched.is_default_branch,
    }


def _enqueue_verify_job(
    session: Session,
    store: ArtifactStore,
    prepared: _PreparedFetch,
    *,
    verify_job_id: UUID,
    artifact_id: UUID,
    queue: TaskQueue,
) -> bool:
    try:
        queue.enqueue("analysis.verify_repo", org_id=prepared.org_id, job_id=verify_job_id)
    except Exception as exc:
        jobs.mark_job_failed(session, prepared.org_id, verify_job_id, exc)
        if prepared.scan_id is not None:
            scans.fail_scan(session, prepared.org_id, prepared.scan_id)
        with suppress(ArtifactError, SQLAlchemyError):
            delete_artifact(
                session,
                store,
                prepared.org_id,
                artifact_id,
                actor_id=None,
                reason="verify_enqueue_failed",
            )
        log.warning(
            "repo verification not queued",
            org_id=str(prepared.org_id),
            job_id=str(verify_job_id),
            scan_id=str(prepared.scan_id) if prepared.scan_id else None,
            error=jobs.describe_error(exc),
        )
        return False
    return True


def _fail_fetch(session: Session, prepared: _PreparedFetch, exc: BaseException) -> None:
    jobs.mark_job_failed(session, prepared.org_id, prepared.job_id, exc)
    if prepared.scan_id is not None:
        scans.fail_scan(session, prepared.org_id, prepared.scan_id)
    log.warning(
        "repository fetch failed",
        org_id=str(prepared.org_id),
        job_id=str(prepared.job_id),
        scan_id=str(prepared.scan_id) if prepared.scan_id else None,
        error=jobs.describe_error(exc),
    )

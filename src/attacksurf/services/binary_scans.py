"""Binary static-analysis job execution (#102, ADR 0028, ADR 0036)."""

from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, replace
from types import MappingProxyType
from uuid import UUID

import structlog
from sqlalchemy import func
from sqlalchemy.orm import Session

from attacksurf.domain.artifacts import (
    ArtifactCorrupt,
    ArtifactError,
    ArtifactKind,
    ArtifactNotFound,
    ArtifactPolicy,
    ArtifactStorageUnavailable,
    ArtifactStore,
)
from attacksurf.domain.assets import AssetError, AssetType
from attacksurf.domain.events import EventDispatcher
from attacksurf.domain.jobs import JobNotFound, TransientJobError
from attacksurf.domain.rules import RULES, Rule
from attacksurf.domain.scanners import (
    AssetRef,
    ScanContext,
    ScannerError,
    ScannerGate,
    ScanOutput,
)
from attacksurf.domain.scans import JobStatus, ScanStatus
from attacksurf.domain.scope import ScopeError, ScopePolicyError
from attacksurf.infra.db.models import Artifact, Asset, Job, Scan
from attacksurf.infra.db.tenancy import get_scoped, scoped
from attacksurf.infra.scanner_runner import run_scanner
from attacksurf.scanners.registry import ScannerRegistry
from attacksurf.services import jobs, scans
from attacksurf.services.artifacts import delete_artifact, stage_artifact
from attacksurf.services.scan_results import persist_scan_output
from attacksurf.services.scans import TERMINAL, load_job_scan

log = structlog.get_logger(__name__)
_BAD_ARTIFACT = "Binary artifact is missing or invalid."
_CORRUPT_ARTIFACT = "Binary artifact failed its integrity check."
_UNAVAILABLE_STORAGE = "Artifact storage is unavailable; the run will be retried."


@dataclass(frozen=True)
class _PreparedBinaryRun:
    org_id: UUID
    job_id: UUID
    scan_id: UUID
    asset_id: UUID
    artifact_id: UUID
    scanner_name: str
    target: AssetRef
    ctx: ScanContext


def run_binary_scan(
    session: Session,
    org_id: UUID,
    job_id: UUID,
    *,
    store: ArtifactStore,
    policy: ArtifactPolicy,
    registry: ScannerRegistry,
    gate: ScannerGate,
    events: EventDispatcher,
    retry_allowed: bool,
    catalog: Mapping[str, Rule] = RULES,
) -> None:
    """Stage an uploaded binary, run the sandboxed native scanner, and persist results."""
    run = _prepare_run(session, org_id, job_id)
    if run is None:
        return

    if not _stage_for_run(session, store, run, retry_allowed=retry_allowed):
        return

    try:
        output = _execute_sandbox(
            session, run, registry=registry, gate=gate, retry_allowed=retry_allowed
        )
    finally:
        with suppress(ArtifactStorageUnavailable):
            store.unstage(run.artifact_id)
    if output is None:
        return

    if not _commit_output(session, run, output, events=events, catalog=catalog):
        return

    if policy.retention_hours == 0:
        _delete_after_analysis(session, store, org_id, run.artifact_id)


def _prepare_run(session: Session, org_id: UUID, job_id: UUID) -> _PreparedBinaryRun | None:
    job = get_scoped(session, Job, job_id, org_id)
    if job is None:
        raise JobNotFound(str(job_id))
    if job.scan_id is None:
        session.rollback()
        jobs.mark_job_skipped(session, org_id, job_id, "Scan is no longer running.")
        return None
    # Lock in ADR 0021 order (scan, then job) so cancellation cannot commit while marking RUNNING.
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
    asset = (
        session.scalars(
            scoped(Asset, org_id).where(Asset.id == job.asset_id),
            execution_options={"populate_existing": True},
        ).one_or_none()
        if job.asset_id is not None
        else None
    )
    if asset is None or not scans.root_is_active(session, org_id, scan):
        session.rollback()
        jobs.mark_job_skipped(session, org_id, job_id, "Asset no longer exists.")
        return None
    root = session.scalars(
        scoped(Asset, org_id).where(Asset.id == scan.root_asset_id),
        execution_options={"populate_existing": True},
    ).one()

    scan_id = scan.id
    artifact_id = _valid_artifact_id(session, org_id, job, scan, asset)
    if artifact_id is None:
        session.rollback()
        _fail_job_and_scan(session, org_id, job_id, scan_id, ScannerError(_BAD_ARTIFACT))
        return None

    scanner_name = job.scanner or "binary.native"
    target = AssetRef(type=asset.type, value=asset.value)
    ctx = ScanContext(
        org_id,
        scan_id,
        AssetRef(type=root.type, value=root.value),
        scan.profile,
        target_details=MappingProxyType(dict(asset.details or {})),
        artifact_id=artifact_id,
    )
    scan.status = ScanStatus.RUNNING
    if scan.started_at is None:
        scan.started_at = func.now()
    session.commit()
    return _PreparedBinaryRun(
        org_id=org_id,
        job_id=job_id,
        scan_id=scan_id,
        asset_id=asset.id,
        artifact_id=artifact_id,
        scanner_name=scanner_name,
        target=target,
        ctx=ctx,
    )


def _stage_for_run(
    session: Session,
    store: ArtifactStore,
    run: _PreparedBinaryRun,
    *,
    retry_allowed: bool,
) -> bool:
    with suppress(ArtifactStorageUnavailable):
        store.unstage(run.artifact_id)
    try:
        stage_artifact(session, store, run.org_id, run.artifact_id)
    except ArtifactNotFound:
        session.rollback()
        _fail_job_and_scan(
            session, run.org_id, run.job_id, run.scan_id, ScannerError(_BAD_ARTIFACT)
        )
        return False
    except ArtifactCorrupt:
        session.rollback()
        _fail_job_and_scan(
            session, run.org_id, run.job_id, run.scan_id, ScannerError(_CORRUPT_ARTIFACT)
        )
        return False
    except ArtifactStorageUnavailable:
        session.rollback()
        if retry_allowed:
            raise TransientJobError(_UNAVAILABLE_STORAGE) from None
        _fail_job_and_scan(
            session, run.org_id, run.job_id, run.scan_id, ScannerError(_UNAVAILABLE_STORAGE)
        )
        return False
    session.rollback()
    return True


def _execute_sandbox(
    session: Session,
    run: _PreparedBinaryRun,
    *,
    registry: ScannerRegistry,
    gate: ScannerGate,
    retry_allowed: bool,
) -> ScanOutput | None:
    scanner = registry.get(run.scanner_name)
    try:
        runtime = gate.check(run.ctx, run.target, scanner)
    except (ScopeError, ScopePolicyError) as exc:
        _fail_job_and_scan(session, run.org_id, run.job_id, run.scan_id, exc)
        return None
    try:
        return run_scanner(scanner, replace(run.ctx, runtime=runtime), run.target)
    except TransientJobError:
        if retry_allowed:
            raise
        _fail_job_and_scan(
            session,
            run.org_id,
            run.job_id,
            run.scan_id,
            ScannerError("Scanner exhausted its retries."),
        )
        return None
    except Exception as exc:
        _fail_job_and_scan(session, run.org_id, run.job_id, run.scan_id, exc)
        return None
    finally:
        runtime.close()


def _commit_output(
    session: Session,
    run: _PreparedBinaryRun,
    output: ScanOutput,
    *,
    events: EventDispatcher,
    catalog: Mapping[str, Rule],
) -> bool:
    job, scan = load_job_scan(session, run.org_id, run.job_id)
    job = session.scalars(
        scoped(Job, run.org_id).where(Job.id == run.job_id).with_for_update(),
        execution_options={"populate_existing": True},
    ).one()
    if job.status in jobs.FINISHED or scan.status in TERMINAL:
        session.rollback()
        jobs.mark_job_skipped(session, run.org_id, run.job_id, "Scan is no longer running.")
        return False

    try:
        produced = persist_scan_output(
            session,
            scan,
            asset_id=run.asset_id,
            output=output,
            catalog=catalog,
            scanner=run.scanner_name,
        )
    except (AssetError, ValueError, LookupError) as exc:
        session.rollback()
        _fail_job_and_scan(session, run.org_id, run.job_id, run.scan_id, exc)
        return False

    job.status = JobStatus.COMPLETED
    job.error = None
    job.finished_at = func.now()
    session.commit()
    for event in produced:
        events.publish(event)
    return True


def _delete_after_analysis(
    session: Session, store: ArtifactStore, org_id: UUID, artifact_id: UUID
) -> None:
    try:
        delete_artifact(
            session,
            store,
            org_id,
            artifact_id,
            actor_id=None,
            reason="analysis_complete",
        )
    except ArtifactError as exc:
        log.warning(
            "binary artifact deletion failed",
            org_id=str(org_id),
            artifact_id=str(artifact_id),
            error=type(exc).__name__,
        )


def _valid_artifact_id(
    session: Session, org_id: UUID, job: Job, scan: Scan, asset: Asset
) -> UUID | None:
    if asset.type is not AssetType.BINARY:
        return None
    raw_id = (scan.stats or {}).get("artifact_id")
    if not isinstance(raw_id, str):
        return None
    try:
        artifact_id = UUID(raw_id)
    except ValueError:
        return None
    artifact = session.scalars(
        scoped(Artifact, org_id).where(Artifact.id == artifact_id),
        execution_options={"populate_existing": True},
    ).one_or_none()
    valid = (
        artifact is not None
        and artifact.deleted_at is None
        and artifact.key_envelope is not None
        and artifact.kind == ArtifactKind.BINARY.value
        and artifact.asset_id == job.asset_id
        and artifact.asset_id == scan.root_asset_id
    )
    return artifact_id if valid else None


def _fail_job_and_scan(
    session: Session, org_id: UUID, job_id: UUID, scan_id: UUID, exc: BaseException
) -> None:
    jobs.mark_job_failed(session, org_id, job_id, exc)
    scans.fail_scan(session, org_id, scan_id)
    log.warning(
        "binary analysis failed",
        org_id=str(org_id),
        job_id=str(job_id),
        scan_id=str(scan_id),
        error=jobs.describe_error(exc),
    )

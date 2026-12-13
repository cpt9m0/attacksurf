"""Shared sandboxed analysis-job execution (#102, #212, ADR 0028, ADR 0035, ADR 0036)."""

from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any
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
from attacksurf.domain.git_fetch import is_valid_commit_sha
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
from attacksurf.services.github_app import is_repo_verified_by_installation
from attacksurf.services.scan_results import persist_scan_output
from attacksurf.services.scans import TERMINAL, load_job_scan

log = structlog.get_logger(__name__)
_UNAVAILABLE_STORAGE = "Artifact storage is unavailable; the run will be retried."


@dataclass(frozen=True)
class AnalysisTargetSpec:
    """Target-specific validation and log labels for an `analysis` queue scan."""

    expected_asset_type: AssetType
    expected_artifact_kind: ArtifactKind
    default_scanner: str
    missing_artifact_message: str
    corrupt_artifact_message: str
    failure_log_event: str
    delete_log_event: str


@dataclass(frozen=True)
class _PreparedAnalysisRun:
    org_id: UUID
    job_id: UUID
    scan_id: UUID
    asset_id: UUID
    artifact_id: UUID
    scanner_name: str
    target: AssetRef
    ctx: ScanContext


def run_analysis_scan(
    session: Session,
    org_id: UUID,
    job_id: UUID,
    *,
    spec: AnalysisTargetSpec,
    store: ArtifactStore,
    policy: ArtifactPolicy,
    registry: ScannerRegistry,
    gate: ScannerGate,
    events: EventDispatcher,
    retry_allowed: bool,
    catalog: Mapping[str, Rule] = RULES,
) -> None:
    """Stage an uploaded artifact, run a sandboxed analysis scanner, and persist results."""
    run = _prepare_run(session, org_id, job_id, spec=spec)
    if run is None:
        return

    if not _stage_for_run(session, store, run, spec=spec, retry_allowed=retry_allowed):
        return

    try:
        output = _execute_sandbox(
            session, run, spec=spec, registry=registry, gate=gate, retry_allowed=retry_allowed
        )
    finally:
        with suppress(ArtifactStorageUnavailable):
            store.unstage(run.artifact_id)
    if output is None:
        return

    if not _commit_output(session, run, spec=spec, output=output, events=events, catalog=catalog):
        return

    if policy.retention_hours == 0 and not _has_pending_analysis_jobs(session, org_id, run.scan_id):
        _delete_after_analysis(session, store, org_id, run.artifact_id, spec=spec)


def _prepare_run(
    session: Session, org_id: UUID, job_id: UUID, *, spec: AnalysisTargetSpec
) -> _PreparedAnalysisRun | None:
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
    artifact_id = _valid_artifact_id(session, org_id, job, scan, asset, spec=spec)
    stats = scan.stats or {}
    repo_commit_sha = None
    if stats.get("artifact_format") == "git_pack" and spec.expected_asset_type is AssetType.REPO:
        commit = stats.get("commit_sha")
        if (
            isinstance(commit, str)
            and is_valid_commit_sha(commit)
            and (
                not stats.get("repo_installation_auth")
                or is_repo_verified_by_installation(session, org_id, asset.id)
            )
            and stats.get("repo_analysis")
            == {"artifact_id": str(artifact_id), "commit_sha": commit}
        ):
            repo_commit_sha = commit
        else:
            artifact_id = None
    if artifact_id is None:
        session.rollback()
        _fail_job_and_scan(
            session,
            org_id,
            job_id,
            scan_id,
            ScannerError(spec.missing_artifact_message),
            spec=spec,
        )
        return None

    scanner_name = job.scanner or spec.default_scanner
    target = AssetRef(type=asset.type, value=asset.value)
    ctx = ScanContext(
        org_id,
        scan_id,
        AssetRef(type=root.type, value=root.value),
        scan.profile,
        target_details=MappingProxyType(dict(asset.details or {})),
        artifact_id=artifact_id,
        repo_commit_sha=repo_commit_sha,
    )
    scan.status = ScanStatus.RUNNING
    if scan.started_at is None:
        scan.started_at = func.now()
    session.commit()
    return _PreparedAnalysisRun(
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
    run: _PreparedAnalysisRun,
    *,
    spec: AnalysisTargetSpec,
    retry_allowed: bool,
) -> bool:
    with suppress(ArtifactStorageUnavailable):
        store.unstage(run.artifact_id)
    try:
        stage_artifact(session, store, run.org_id, run.artifact_id)
    except ArtifactNotFound:
        session.rollback()
        _fail_job_and_scan(
            session,
            run.org_id,
            run.job_id,
            run.scan_id,
            ScannerError(spec.missing_artifact_message),
            spec=spec,
        )
        return False
    except ArtifactCorrupt:
        session.rollback()
        _fail_job_and_scan(
            session,
            run.org_id,
            run.job_id,
            run.scan_id,
            ScannerError(spec.corrupt_artifact_message),
            spec=spec,
        )
        return False
    except ArtifactStorageUnavailable:
        session.rollback()
        if retry_allowed:
            raise TransientJobError(_UNAVAILABLE_STORAGE) from None
        _fail_job_and_scan(
            session,
            run.org_id,
            run.job_id,
            run.scan_id,
            ScannerError(_UNAVAILABLE_STORAGE),
            spec=spec,
        )
        return False
    session.rollback()
    return True


def _execute_sandbox(
    session: Session,
    run: _PreparedAnalysisRun,
    *,
    spec: AnalysisTargetSpec,
    registry: ScannerRegistry,
    gate: ScannerGate,
    retry_allowed: bool,
) -> ScanOutput | None:
    scanner = registry.get(run.scanner_name)
    try:
        runtime = gate.check(run.ctx, run.target, scanner)
    except (ScopeError, ScopePolicyError) as exc:
        _fail_job_and_scan(session, run.org_id, run.job_id, run.scan_id, exc, spec=spec)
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
            spec=spec,
        )
        return None
    except Exception as exc:
        _fail_job_and_scan(session, run.org_id, run.job_id, run.scan_id, exc, spec=spec)
        return None
    finally:
        runtime.close()


def _commit_output(
    session: Session,
    run: _PreparedAnalysisRun,
    *,
    spec: AnalysisTargetSpec,
    output: ScanOutput,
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
        _fail_job_and_scan(session, run.org_id, run.job_id, run.scan_id, exc, spec=spec)
        return False

    if spec.expected_asset_type is AssetType.REPO:
        # Asset details follow the latest scan; keep this scan's counts/truncation with its result.
        for observation in output.observations:
            if observation.asset != run.target:
                continue
            secret_details = observation.details.get("secrets_scan")
            if isinstance(secret_details, dict):
                counts = {
                    key: secret_details[key]
                    for key in ("suppressed", "ignore_file_ignored", "history_scanned")
                    if key in secret_details
                }
                if counts:
                    scan.stats = {**(scan.stats or {}), "secrets_scan": counts}
            sast_details = observation.details.get("sast_scan")
            if isinstance(sast_details, dict):
                coverage = {
                    key: sast_details[key]
                    for key in ("findings_truncated", "repo_capped", "capped_rules")
                    if key in sast_details
                }
                if coverage:
                    scan.stats = {**(scan.stats or {}), "sast_scan": coverage}
            _merge_repo_summary_inventory(scan, observation.details)
            break
    job.status = JobStatus.COMPLETED
    job.error = None
    job.finished_at = func.now()
    session.commit()
    for event in produced:
        events.publish(event)
    return True


def _merge_repo_summary_inventory(scan: Scan, details: Mapping[str, Any]) -> None:
    """Snapshot scan-specific repo facts onto `Scan.stats` so newer rescans cannot drift it."""
    existing = (scan.stats or {}).get("repo_summary_inventory")
    inv: dict[str, Any] = dict(existing) if isinstance(existing, Mapping) else {}

    if "languages" in details and isinstance(details["languages"], list):
        inv["languages"] = list(details["languages"])
    if "repo_inventory" in details and isinstance(details["repo_inventory"], Mapping):
        inv["repo_inventory"] = dict(details["repo_inventory"])

    deps_scan = details.get("deps_scan")
    if isinstance(deps_scan, Mapping):
        deps_snap = {
            key: list(deps_scan[key])
            for key in ("ecosystems", "frameworks", "manifest_paths")
            if isinstance(deps_scan.get(key), list)
        }
        if deps_snap:
            inv["deps_scan"] = deps_snap
        extraction = deps_scan.get("extraction")
        if isinstance(extraction, Mapping):
            _snapshot_size_stats(inv, extraction)

    secrets_scan = details.get("secrets_scan")
    if isinstance(secrets_scan, Mapping):
        if "history_scanned" in secrets_scan:
            inv["history_scanned"] = bool(secrets_scan["history_scanned"])
        _snapshot_size_stats(inv, secrets_scan)

    for key in ("config_scan", "sast_scan"):
        section = details.get(key)
        if isinstance(section, Mapping):
            _snapshot_size_stats(inv, section)

    if inv:
        scan.stats = {**(scan.stats or {}), "repo_summary_inventory": inv}


def _snapshot_size_stats(inv: dict[str, Any], source: Mapping[str, Any]) -> None:
    if "files" in inv:
        return
    files = source.get("files")
    if not isinstance(files, int) or isinstance(files, bool):
        return
    inv["files"] = files
    total_bytes = source.get("total_bytes")
    if isinstance(total_bytes, int) and not isinstance(total_bytes, bool):
        inv["total_bytes"] = total_bytes


def _has_pending_analysis_jobs(session: Session, org_id: UUID, scan_id: UUID) -> bool:
    """True while another `analysis` job on `scan_id` still needs the artifact."""
    return (
        session.scalars(
            scoped(Job, org_id).where(
                Job.scan_id == scan_id,
                Job.stage == "analysis",
                Job.status.in_((JobStatus.QUEUED, JobStatus.RUNNING)),
            )
        ).first()
        is not None
    )


def _delete_after_analysis(
    session: Session,
    store: ArtifactStore,
    org_id: UUID,
    artifact_id: UUID,
    *,
    spec: AnalysisTargetSpec,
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
            spec.delete_log_event,
            org_id=str(org_id),
            artifact_id=str(artifact_id),
            error=type(exc).__name__,
        )


def _valid_artifact_id(
    session: Session,
    org_id: UUID,
    job: Job,
    scan: Scan,
    asset: Asset,
    *,
    spec: AnalysisTargetSpec,
) -> UUID | None:
    if asset.type is not spec.expected_asset_type:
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
        and artifact.kind == spec.expected_artifact_kind.value
        and artifact.asset_id == job.asset_id
        and artifact.asset_id == scan.root_asset_id
    )
    return artifact_id if valid else None


def _fail_job_and_scan(
    session: Session,
    org_id: UUID,
    job_id: UUID,
    scan_id: UUID,
    exc: BaseException,
    *,
    spec: AnalysisTargetSpec,
) -> None:
    jobs.mark_job_failed(session, org_id, job_id, exc)
    scans.fail_scan(session, org_id, scan_id)
    log.warning(
        spec.failure_log_event,
        org_id=str(org_id),
        job_id=str(job_id),
        scan_id=str(scan_id),
        error=jobs.describe_error(exc),
    )

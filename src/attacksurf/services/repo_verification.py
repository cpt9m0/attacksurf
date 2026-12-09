"""Repository ownership verification via `.attacksurf-verify` in the sandbox (#89, ADR 0017)."""

import json
import re
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

import structlog
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import func
from sqlalchemy.orm import Session

from attacksurf.domain.artifacts import (
    ArtifactCorrupt,
    ArtifactError,
    ArtifactKind,
    ArtifactNotFound,
    ArtifactStorageUnavailable,
    ArtifactStore,
)
from attacksurf.domain.assets import UPLOAD_PREFIX, AssetType
from attacksurf.domain.jobs import JobNotFound, TaskQueue, TransientJobError
from attacksurf.domain.sandbox import SandboxResult, SandboxRunner
from attacksurf.domain.scanners import ScannerError
from attacksurf.domain.scans import JobStatus, ScanStatus
from attacksurf.domain.verification import PROOF_VALID_FOR, VerificationMethod, VerificationStatus
from attacksurf.infra.db.models import Artifact, Asset, Job, Scan, Verification
from attacksurf.infra.db.tenancy import get_scoped, scoped
from attacksurf.services import jobs, repos, scans, verifications
from attacksurf.services.artifacts import delete_artifact, stage_artifact
from attacksurf.services.audit import audit
from attacksurf.services.scans import TERMINAL

log = structlog.get_logger(__name__)

VERIFY_ANALYZER = "repo-verify"
MAX_VERIFY_STDOUT_BYTES = 64 * 1024
MAX_VERIFY_LINES = 50
MAX_VERIFY_LINE_CHARS = 256
_EXIT_REJECTED = 3
_EXIT_ERROR = 4
_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_REJECTED_REASONS = frozenset(
    {
        "unknown_format",
        "corrupt_archive",
        "entry_count_cap",
        "file_size_cap",
        "total_size_cap",
        "ratio_cap",
        "depth_cap",
    }
)
_ERROR_REASONS = frozenset({"io_error"})
_UNAVAILABLE_STORAGE = "Artifact storage is unavailable; the verification will be retried."
_UNVERIFIED_INSTRUCTIONS = (
    "Repository ownership is not verified. Add .attacksurf-verify to the default branch root "
    "using the token on the repository page, then click Verify now."
)
_NON_DEFAULT_REF_INSTRUCTIONS = "Start a scan on the default branch to verify repository ownership."
_STALE_PROOF_INSTRUCTIONS = "Start a new scan to check ownership against a fresh fetch."


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class VerifyOkPayload(_StrictModel):
    version: Literal[1]
    status: Literal["ok"]
    head_commit: str = Field(pattern=_SHA1_RE.pattern)
    present: bool
    oversized: bool
    lines: tuple[str, ...] = Field(max_length=MAX_VERIFY_LINES)


class VerifyFailurePayload(_StrictModel):
    version: Literal[1]
    status: Literal["rejected", "error"]
    reason: str = Field(min_length=1, max_length=64)


@dataclass(frozen=True)
class _PreparedVerify:
    org_id: UUID
    job_id: UUID
    scan_id: UUID | None
    asset_id: UUID
    asset_value: str
    artifact_id: UUID
    expected_commit_sha: str
    is_default_branch: bool
    observed_at: datetime | None


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _parse_failure(parsed: Mapping[str, Any], allowed_reasons: frozenset[str]) -> str:
    try:
        failure = VerifyFailurePayload.model_validate(parsed)
    except ValidationError:
        raise ScannerError("Repository verification returned an invalid result.") from None
    if failure.reason in allowed_reasons:
        return failure.reason
    raise ScannerError("Repository verification returned an invalid result.")


def parse_verify_output(result: SandboxResult) -> VerifyOkPayload:
    """Validate untrusted JSON output from `sandbox_tools/verify_repo.py`."""
    if result.timed_out:
        raise ScannerError("Repository verification timed out.")
    if result.output_exceeded or len(result.stdout) > MAX_VERIFY_STDOUT_BYTES:
        raise ScannerError("Repository verification output exceeded the size limit.")
    try:
        parsed = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ScannerError("Repository verification returned an invalid result.") from None
    if not isinstance(parsed, Mapping):
        raise ScannerError("Repository verification returned an invalid result.")

    status = parsed.get("status")
    if status == "ok" and result.exit_code == 0:
        try:
            payload = VerifyOkPayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Repository verification returned an invalid result.") from None
        if any(not line or len(line) > MAX_VERIFY_LINE_CHARS for line in payload.lines):
            raise ScannerError("Repository verification returned an invalid result.")
        return payload
    if status == "rejected" and result.exit_code == _EXIT_REJECTED:
        reason = _parse_failure(parsed, _REJECTED_REASONS)
        raise ScannerError(f"Repository pack rejected by verifier ({reason}).")
    if status == "error" and result.exit_code == _EXIT_ERROR:
        reason = _parse_failure(parsed, _ERROR_REASONS)
        raise ScannerError(f"Repository verification failed ({reason}).")
    raise ScannerError("Repository verification returned an invalid result.")


def run_repo_verification(
    session: Session,
    org_id: UUID,
    job_id: UUID,
    *,
    store: ArtifactStore,
    sandbox: SandboxRunner,
    queue: TaskQueue,
    retry_allowed: bool,
) -> VerificationStatus | None:
    """Verify `.attacksurf-verify` on a fetched pack inside the sandbox and enforce ownership."""
    prepared = _prepare_verify(session, org_id, job_id)
    if prepared is None:
        return None

    if not _stage_for_verify(session, store, prepared, retry_allowed=retry_allowed):
        return None

    try:
        result = sandbox.run(VERIFY_ANALYZER, prepared.artifact_id)
    except TransientJobError:
        if retry_allowed:
            raise
        _fail_verify(
            session,
            store,
            prepared,
            ScannerError("Repository verification exhausted its retries."),
        )
        return None
    except Exception as exc:
        _fail_verify(session, store, prepared, exc)
        return None
    finally:
        with suppress(ArtifactStorageUnavailable):
            store.unstage(prepared.artifact_id)

    try:
        payload = parse_verify_output(result)
        if payload.head_commit != prepared.expected_commit_sha:
            raise ScannerError("Fetched repository commit did not match the expected revision.")
    except Exception as exc:
        _fail_verify(session, store, prepared, exc)
        return None

    return _commit_verify(session, store, prepared, payload, queue=queue)


def _prepare_verify(session: Session, org_id: UUID, job_id: UUID) -> _PreparedVerify | None:
    job = get_scoped(session, Job, job_id, org_id)
    if job is None:
        raise JobNotFound(str(job_id))
    scan: Scan | None = None
    if job.scan_id is not None:
        # Lock in ADR 0021 order (scan, then job).
        scan = session.scalars(
            scoped(Scan, org_id).where(Scan.id == job.scan_id).with_for_update(),
            execution_options={"populate_existing": True},
        ).one_or_none()
    job = session.scalars(
        scoped(Job, org_id).where(Job.id == job_id).with_for_update(),
        execution_options={"populate_existing": True},
    ).one()
    if job.status in jobs.FINISHED or (
        job.scan_id is not None and (scan is None or scan.status in TERMINAL)
    ):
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
    if (
        asset is None
        or asset.type is not AssetType.REPO
        or asset.parent_id is not None
        or not asset.is_active
        or asset.value.startswith(UPLOAD_PREFIX)
        or (scan is not None and not scans.root_is_active(session, org_id, scan))
    ):
        session.rollback()
        jobs.mark_job_skipped(session, org_id, job_id, "Asset no longer exists.")
        return None

    source_meta = scan.stats if scan is not None else job.parameters
    if not isinstance(source_meta, dict):
        source_meta = {}
    artifact_id = _valid_artifact_id(session, org_id, asset.id, source_meta)
    expected_sha = source_meta.get("commit_sha")
    if (
        artifact_id is None
        or not isinstance(expected_sha, str)
        or not _SHA1_RE.fullmatch(expected_sha)
    ):
        session.rollback()
        jobs.mark_job_failed(
            session, org_id, job_id, ScannerError("Repository artifact is missing or invalid.")
        )
        if scan is not None:
            scans.fail_scan(session, org_id, scan.id)
        return None

    is_default_branch = source_meta.get("is_default_branch") is not False
    prepared = _PreparedVerify(
        org_id=org_id,
        job_id=job_id,
        scan_id=scan.id if scan is not None else None,
        asset_id=asset.id,
        asset_value=asset.value,
        artifact_id=artifact_id,
        expected_commit_sha=expected_sha,
        is_default_branch=is_default_branch,
        observed_at=_parse_observation_time(source_meta.get("ref_observed_at")),
    )
    session.rollback()
    return prepared


def _parse_observation_time(raw: object) -> datetime | None:
    if isinstance(raw, str):
        with suppress(ValueError):
            value = datetime.fromisoformat(raw)
            if value.tzinfo is not None:
                return value
    return None


def _valid_artifact_id(
    session: Session, org_id: UUID, asset_id: UUID, meta: dict[str, Any]
) -> UUID | None:
    raw_id = meta.get("artifact_id")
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
        and artifact.kind == ArtifactKind.REPO.value
        and artifact.asset_id == asset_id
    )
    return artifact_id if valid else None


def _stage_for_verify(
    session: Session,
    store: ArtifactStore,
    prepared: _PreparedVerify,
    *,
    retry_allowed: bool,
) -> bool:
    with suppress(ArtifactStorageUnavailable):
        store.unstage(prepared.artifact_id)
    try:
        stage_artifact(session, store, prepared.org_id, prepared.artifact_id)
    except ArtifactNotFound:
        session.rollback()
        _fail_verify(
            session, store, prepared, ScannerError("Repository artifact is missing or invalid.")
        )
        return False
    except ArtifactCorrupt:
        session.rollback()
        _fail_verify(
            session,
            store,
            prepared,
            ScannerError("Repository artifact failed its integrity check."),
        )
        return False
    except ArtifactStorageUnavailable:
        session.rollback()
        if retry_allowed:
            raise TransientJobError(_UNAVAILABLE_STORAGE) from None
        _fail_verify(session, store, prepared, ScannerError(_UNAVAILABLE_STORAGE))
        return False
    session.rollback()
    return True


def _apply_observed_proof(
    session: Session,
    verification: Verification,
    observed_at: datetime | None,
    payload: VerifyOkPayload,
) -> VerificationStatus | None:
    # The caller holds the proof row lock through the check and update.
    last_check = verification.last_checked_at
    if (
        observed_at is None
        or observed_at <= datetime.now(UTC) - PROOF_VALID_FOR
        or (last_check is not None and observed_at <= last_check)
    ):
        return None
    lines = payload.lines if payload.present and not payload.oversized else ()
    return verifications.record_repo_check(session, verification, lines, now=observed_at)


def _commit_verify(
    session: Session,
    store: ArtifactStore,
    prepared: _PreparedVerify,
    payload: VerifyOkPayload,
    *,
    queue: TaskQueue,
) -> VerificationStatus | None:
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
    if job.status in jobs.FINISHED or (
        prepared.scan_id is not None
        and (
            scan is None
            or scan.status in TERMINAL
            or not scans.root_is_active(session, prepared.org_id, scan)
        )
    ):
        session.rollback()
        jobs.mark_job_skipped(
            session, prepared.org_id, prepared.job_id, "Scan is no longer running."
        )
        if prepared.scan_id is None:
            _quiet_delete(
                session, store, prepared.org_id, prepared.artifact_id, "verification_cancelled"
            )
        return None

    verification = session.scalars(
        scoped(Verification, prepared.org_id)
        .where(
            Verification.asset_id == prepared.asset_id,
            Verification.method == VerificationMethod.REPO_FILE,
        )
        .with_for_update(),
        execution_options={"populate_existing": True},
    ).one_or_none()
    previous = verification.status if verification is not None else None
    new_status: VerificationStatus | None = VerificationStatus.PENDING
    if verification is not None and prepared.is_default_branch:
        new_status = _apply_observed_proof(session, verification, prepared.observed_at, payload)

    if (
        new_status is not None
        and new_status is not previous
        and new_status
        in (
            VerificationStatus.VERIFIED,
            VerificationStatus.REVOKED,
        )
    ):
        audit(
            session,
            prepared.org_id,
            f"asset.ownership_{new_status.value}",
            target_type="asset",
            target_id=str(prepared.asset_id),
            details={
                "value": prepared.asset_value,
                "method": VerificationMethod.REPO_FILE.value,
                "commit_sha": prepared.expected_commit_sha,
            },
        )

    job.status = JobStatus.SKIPPED if new_status is None else JobStatus.COMPLETED
    job.error = _STALE_PROOF_INSTRUCTIONS if new_status is None else None
    job.finished_at = func.now()

    if new_status is not VerificationStatus.VERIFIED:
        instructions = job.error or (
            _UNVERIFIED_INSTRUCTIONS
            if prepared.is_default_branch
            else _NON_DEFAULT_REF_INSTRUCTIONS
        )
        status = new_status.value if new_status is not None else "stale"
        if scan is not None:
            _skip_code_workflow(
                session,
                prepared,
                scan.id,
                instructions,
                chained=(job.parameters or {}).get("analysis_chained") is True,
            )
            scan.stats = {**(scan.stats or {}), "ownership_skipped": True}
            scan.status = ScanStatus.COMPLETED
            scan.finished_at = func.now()
            audit(
                session,
                prepared.org_id,
                "repo.scan_skipped_unverified",
                target_type="scan",
                target_id=str(scan.id),
                details={
                    "asset_id": str(prepared.asset_id),
                    "value": prepared.asset_value,
                    "status": status,
                },
            )
        session.commit()
        _quiet_delete(session, store, prepared.org_id, prepared.artifact_id, "ownership_unverified")
        log.info(
            "repository ownership not verified",
            org_id=str(prepared.org_id),
            asset_id=str(prepared.asset_id),
            status=status,
        )
        return new_status

    if scan is not None:
        repos.authorize_fetched_repo_analysis(
            scan, artifact_id=prepared.artifact_id, commit_sha=prepared.expected_commit_sha
        )
        if (job.parameters or {}).get("analysis_chained") is True:
            session.commit()
        else:
            repos.enqueue_fetched_repo_analysis(session, queue, scan)
    else:
        session.commit()
        _quiet_delete(
            session, store, prepared.org_id, prepared.artifact_id, "verification_complete"
        )
    log.info(
        "repository ownership verified",
        org_id=str(prepared.org_id),
        asset_id=str(prepared.asset_id),
        commit_sha=prepared.expected_commit_sha,
    )
    return new_status


def _skip_code_workflow(
    session: Session,
    prepared: _PreparedVerify,
    scan_id: UUID,
    instructions: str,
    *,
    chained: bool,
) -> None:
    if chained:
        followup_jobs = session.scalars(
            scoped(Job, prepared.org_id)
            .where(
                Job.scan_id == scan_id,
                Job.stage.in_(("analysis", "diff", "finalize", "failure")),
            )
            .with_for_update()
        ).all()
    else:
        followup_jobs = [
            jobs.record_job(
                session,
                org_id=prepared.org_id,
                scan_id=scan_id,
                stage="analysis",
                scanner=scanner_name,
                asset_id=prepared.asset_id,
            )
            for scanner_name in repos.CODE_SCANNERS
        ]
    for skipped in followup_jobs:
        skipped.status = JobStatus.SKIPPED
        skipped.error = instructions
        skipped.finished_at = func.now()


def _quiet_delete(
    session: Session, store: ArtifactStore, org_id: UUID, artifact_id: UUID, reason: str
) -> None:
    try:
        delete_artifact(session, store, org_id, artifact_id, actor_id=None, reason=reason)
    except ArtifactError as exc:
        session.rollback()
        log.warning(
            "verification artifact deletion failed",
            org_id=str(org_id),
            artifact_id=str(artifact_id),
            reason=reason,
            error=type(exc).__name__,
        )


def _fail_verify(
    session: Session, store: ArtifactStore, prepared: _PreparedVerify, exc: BaseException
) -> None:
    jobs.mark_job_failed(session, prepared.org_id, prepared.job_id, exc)
    if prepared.scan_id is not None:
        scans.fail_scan(session, prepared.org_id, prepared.scan_id)
        scan = get_scoped(session, Scan, prepared.scan_id, prepared.org_id)
        if scan is not None and scan.status is ScanStatus.COMPLETED:
            # A duplicate delivery may fail after the original finished and kept the pack.
            session.rollback()
            return
    _quiet_delete(session, store, prepared.org_id, prepared.artifact_id, "verification_failed")
    log.warning(
        "repository verification failed",
        org_id=str(prepared.org_id),
        job_id=str(prepared.job_id),
        scan_id=str(prepared.scan_id) if prepared.scan_id else None,
        error=jobs.describe_error(exc),
    )

"""AI triage (ADR 0029): which findings a scan sends, the jobs that send them, and where the
judgments go.

`run_triage`, `run_triage_batch`, `finish_triage` and `fail_triage` are the `ai.*` job use
cases and commit; the other public functions are building blocks and don't. Every query is
scoped by `org_id`.
"""

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import structlog
from pydantic import ValidationError
from sqlalchemy import func
from sqlalchemy.orm import Session

from attacksurf.ai.factory import build_provider
from attacksurf.ai.schemas import MAX_FINDINGS_PER_BATCH, FindingTriage, StoredTriage
from attacksurf.ai.triage import (
    EVIDENCE_ITEMS_PER_FINDING,
    MAX_BINARY_COMPONENTS,
    MAX_BINARY_CONTEXT_DIGEST_FINDINGS,
    MAX_BINARY_LIBRARIES,
    MAX_BINARY_PERMISSIONS,
    MAX_BINARY_SDKS,
    MAX_BINARY_SLICES,
    MAX_OTHER_FINDINGS,
    MAX_WEB_CONTEXT_DIGEST_FINDINGS,
    MAX_WEB_CONTEXT_HEADERS,
    MAX_WEB_CONTEXT_TECHNOLOGIES,
    TRIAGE_CODE_PROMPT_VERSION,
    TRIAGE_PROMPT_VERSION,
    TRIAGE_PURPOSE,
    BinaryComponent,
    BinaryContext,
    BinarySliceSummary,
    RelatedFinding,
    SnippetStats,
    TriageBatch,
    TriageCacheInput,
    TriageEvidence,
    TriageFinding,
    WebContext,
    WebTechnology,
    binary_context_digest,
    code_context_digest,
    extract_binary_hints,
    extract_host_hints,
    is_binary_asset,
    is_binary_network_library,
    is_code_asset,
    is_excluded_context_header,
    is_google_client_sdk,
    match_results,
    prepare_triage,
    prompt_version_for,
    send_prepared,
    triage_cache_key,
    web_context_digest,
)
from attacksurf.config import Settings
from attacksurf.domain.assets import AssetType
from attacksurf.domain.findings import ACTIVE_STATUSES, SEVERITY_RANK, Severity
from attacksurf.domain.jobs import AIQueue, JobNotFound, JobTask, TaskQueue
from attacksurf.domain.llm import LLMConfig, LLMError, LLMUnavailable
from attacksurf.domain.net import DnsResolver
from attacksurf.domain.scans import JobStatus
from attacksurf.infra.db.models import (
    Asset,
    Evidence,
    Finding,
    FindingObservation,
    Job,
    LLMUsage,
)
from attacksurf.infra.db.tenancy import get_scoped, scoped
from attacksurf.services import jobs, notifications, org_settings
from attacksurf.services.audit import audit
from attacksurf.services.llm_usage import record_llm_usage
from attacksurf.services.scans import load_job_scan, root_is_active

log = structlog.get_logger(__name__)

# The jobs of one run, after the `triage` coordinator that `finalize_scan` queues.
COORDINATOR_STAGE = "triage"
BATCH_STAGE = "triage_batch"
DONE_STAGE = "triage_done"
FAILURE_STAGE = "triage_failure"
SUMMARY_STAGE = "summary"
# AI work, not scan work: the scan's own progress leaves these out.
TRIAGE_STAGES = (COORDINATOR_STAGE, BATCH_STAGE, DONE_STAGE, FAILURE_STAGE, SUMMARY_STAGE)


@dataclass(frozen=True)
class AssetTriage:
    """One asset's batch for one call, with what storing its judgments needs."""

    asset_id: UUID
    batch: TriageBatch
    finding_ids: Mapping[str, UUID]  # batch ref -> finding
    cache_keys: Mapping[str, str]  # batch ref -> the cache key its judgment answers
    prompt_version: str = TRIAGE_PROMPT_VERSION


CODE_SNIPPETS_SENT = "ai.code_snippets_sent"  # audit action (ADR 0037)


def run_triage(
    session: Session,
    queue: AIQueue,
    org_id: UUID,
    job_id: UUID,
    settings: Settings,
    *,
    resolver: DnsResolver | None = None,
) -> None:
    """The `ai.triage` job: gate, then one `ai.triage_batch` job per asset with work.

    The batch jobs run in parallel and `ai.triage_done` follows them; if a batch crashes,
    `ai.triage_failed` runs instead. When there is nothing new to triage, `ai.summarize` is
    queued directly so an unchanged scan still gets an exposure summary (ADR 0030). A
    redelivered coordinator reuses its job rows.
    """
    config = org_settings.enforce_triage_budget(
        session, org_id, job_id, settings, resolver=resolver
    )
    if config is None:
        job = get_scoped(session, Job, job_id, org_id)
        if job is not None and job.scan_id is not None:
            notifications.queue_scan_notification(session, queue, org_id, job.scan_id)
        return
    _, scan = load_job_scan(session, org_id, job_id)  # the scan lock: one run plans at a time
    if not root_is_active(session, org_id, scan):
        session.rollback()
        jobs.mark_job_skipped(session, org_id, job_id, "The domain was archived.")
        return
    scan_id = scan.id
    asset_ids = assets_to_triage(
        session,
        org_id,
        scan_id,
        model=config.model,
        include_info=settings.llm_triage_include_info,
        code_snippets=org_settings.code_snippets_enabled(session, org_id),
    )
    if not asset_ids:
        session.rollback()
        _queue_summary(session, queue, org_id, scan_id)
        return
    header = tuple(
        _job_task(
            session,
            org_id,
            scan_id,
            stage=BATCH_STAGE,
            task_name="ai.triage_batch",
            asset_id=asset_id,
        )
        for asset_id in asset_ids
    )
    tail = (_job_task(session, org_id, scan_id, stage=DONE_STAGE, task_name="ai.triage_done"),)
    error = _job_task(session, org_id, scan_id, stage=FAILURE_STAGE, task_name="ai.triage_failed")
    jobs.enqueue_workflow(session, queue, header, tail, error)


def run_triage_batch(
    session: Session,
    org_id: UUID,
    job_id: UUID,
    settings: Settings,
    *,
    retry_allowed: bool,
    resolver: DnsResolver | None = None,
    now: datetime | None = None,
) -> None:
    """The `ai.triage_batch` job: one LLM call for one asset's findings.

    Like a scanner job it records its own failures, so the run goes on for the other assets; it
    raises only `LLMUnavailable`, and only while Celery may still retry.
    """
    config = org_settings.enforce_triage_budget(
        session, org_id, job_id, settings, resolver=resolver
    )
    if config is None:
        return
    job = get_scoped(session, Job, job_id, org_id)
    if job is None or job.scan_id is None or job.asset_id is None:
        raise JobNotFound(str(job_id))
    planned = build_asset_batch(
        session,
        org_id,
        job.scan_id,
        job.asset_id,
        model=config.model,
        include_info=settings.llm_triage_include_info,
        code_snippets=org_settings.code_snippets_enabled(session, org_id),
    )
    scan_id = job.scan_id
    session.rollback()  # no transaction stays open during a call that can take minutes
    if planned is None:
        return  # nothing left: a redelivery after success, or another run got there first
    # Redaction happens here, before anything leaves the process (ADR 0037).
    prepared = prepare_triage(planned.batch)
    try:
        result = send_prepared(build_provider(config), prepared)
    except LLMError as exc:
        usage = record_llm_usage(session, org_id, config, purpose=TRIAGE_PURPOSE, outcome=exc)
        # The payload left the process even though the call failed: it is audited all the same.
        record_code_egress(session, org_id, usage, planned, prepared.stats, scan_id=scan_id)
        if prepared.stats is None and prepared.redactions > 0:
            usage.redaction_count = prepared.redactions
        session.commit()  # tokens a failed call spent still count against the budget
        if isinstance(exc, LLMUnavailable) and retry_allowed:
            raise
        jobs.mark_job_failed(session, org_id, job_id, exc)
        log.warning(
            "triage batch failed",
            org_id=str(org_id),
            job_id=str(job_id),
            error=jobs.describe_error(exc),
        )
        return
    usage = record_llm_usage(session, org_id, config, purpose=TRIAGE_PURPOSE, outcome=result)
    record_code_egress(session, org_id, usage, planned, prepared.stats, scan_id=scan_id)
    if prepared.stats is None and prepared.redactions > 0:
        usage.redaction_count = prepared.redactions
    store_triage(
        session,
        org_id,
        planned,
        match_results(planned.batch, result.parsed),
        config=config,
        triaged_at=now or datetime.now(UTC),
    )
    session.commit()


def finish_triage(session: Session, queue: TaskQueue, org_id: UUID, job_id: UUID) -> None:
    """The `ai.triage_done` job: close the unused failure job, then queue `ai.summarize`."""
    scan_id = _scan_of(session, org_id, job_id)
    _close_queued(session, org_id, scan_id, (FAILURE_STAGE,), JobStatus.SKIPPED, error=None)
    session.commit()
    _queue_summary(session, queue, org_id, scan_id)


def _queue_summary(session: Session, queue: TaskQueue, org_id: UUID, scan_id: UUID) -> None:
    """Queue one `ai.summarize` job per scan; broker errors stay contained (ADR 0030)."""
    existing = session.scalars(
        scoped(Job, org_id).where(Job.scan_id == scan_id, Job.stage == SUMMARY_STAGE)
    ).first()
    if existing is not None:
        return
    try:
        jobs.create_job(
            session,
            queue,
            org_id=org_id,
            scan_id=scan_id,
            stage=SUMMARY_STAGE,
            task_name="ai.summarize",
        )
    except Exception as exc:
        log.warning(
            "summary not queued",
            org_id=str(org_id),
            scan_id=str(scan_id),
            error=jobs.describe_error(exc),
        )


def fail_triage(
    session: Session, org_id: UUID, job_id: UUID, *, queue: TaskQueue | None = None
) -> None:
    """The `ai.triage_failed` job: a batch crashed, so close the run's queued jobs.

    The scan completed before triage started and is never touched.
    """
    scan_id = _scan_of(session, org_id, job_id)
    _close_queued(
        session,
        org_id,
        scan_id,
        (BATCH_STAGE, DONE_STAGE),
        JobStatus.FAILED,
        error="AI triage stopped after an unexpected error.",
    )
    session.commit()
    if queue is not None:
        notifications.queue_scan_notification(session, queue, org_id, scan_id)


def assets_to_triage(
    session: Session,
    org_id: UUID,
    scan_id: UUID,
    *,
    model: str,
    include_info: bool,
    code_snippets: bool = False,
) -> list[UUID]:
    """Assets with at least one finding this scan observed and `model` hasn't judged yet.

    `code_snippets` is the org's current opt-in: a repository judgment made with the other
    setting is not current (ADR 0037).
    """
    findings = _untriaged(
        session,
        org_id,
        scan_id,
        model=model,
        include_info=include_info,
        code_snippets=code_snippets,
    )
    return sorted({finding.asset_id for finding in findings})


def build_asset_batch(
    session: Session,
    org_id: UUID,
    scan_id: UUID,
    asset_id: UUID,
    *,
    model: str,
    include_info: bool,
    code_snippets: bool = False,
) -> AssetTriage | None:
    """The asset's most severe untriaged findings, at most `MAX_FINDINGS_PER_BATCH`, or None.

    One call per asset per scan keeps every job inside Celery's time limit; findings past the
    cap are sent by a later scan, when the ones judged now are cache hits (ADR 0029).
    Repository batches carry `code_snippets`; other assets ignore it.
    """
    findings = _untriaged(
        session,
        org_id,
        scan_id,
        model=model,
        include_info=include_info,
        asset_id=asset_id,
        code_snippets=code_snippets,
    )[:MAX_FINDINGS_PER_BATCH]
    asset = get_scoped(session, Asset, asset_id, org_id)
    if not findings or asset is None:
        return None
    evidence = _latest_evidence(session, org_id, [finding.id for finding in findings])
    refs = [f"F{index}" for index in range(1, len(findings) + 1)]
    is_code = is_code_asset(asset.type)
    web_context: WebContext | None = None
    binary_context: BinaryContext | None = None
    context_digest: str | None = None
    if asset.type is AssetType.URL:
        active_findings = session.scalars(
            scoped(Finding, org_id).where(
                Finding.asset_id == asset.id,
                Finding.status.in_(ACTIVE_STATUSES),
            )
        ).all()
        web_context = _web_context_from_rows(
            asset,
            active_findings,
            exclude_ids={finding.id for finding in findings},
        )
        context_digest = web_context_digest(
            _web_context_from_rows(
                asset,
                active_findings,
                exclude_ids=set(),
                max_other_findings=MAX_WEB_CONTEXT_DIGEST_FINDINGS,
            )
        )
    elif is_binary_asset(asset.type):
        active_findings = session.scalars(
            scoped(Finding, org_id).where(
                Finding.asset_id == asset.id,
                Finding.status.in_(ACTIVE_STATUSES),
            )
        ).all()
        binary_context = _binary_context_from_rows(
            asset,
            active_findings,
            exclude_ids={finding.id for finding in findings},
        )
        context_digest = binary_context_digest(
            _binary_context_from_rows(
                asset,
                active_findings,
                exclude_ids=set(),
                max_other_findings=MAX_BINARY_CONTEXT_DIGEST_FINDINGS,
            )
        )
    elif is_code:
        context_digest = code_context_digest(code_snippets)
    prompt_version = prompt_version_for(asset.type)
    batch = TriageBatch(
        asset_value=asset.value,
        asset_type=asset.type,
        findings=tuple(
            TriageFinding(
                ref=ref,
                rule_id=finding.rule_id,
                title=finding.title,
                description=finding.description,
                severity=finding.severity,
                confidence=finding.confidence,
                location=finding.location,
                evidence=evidence.get(finding.id, ()),
            )
            for ref, finding in zip(refs, findings, strict=True)
        ),
        web_context=web_context,
        binary_context=binary_context,
        code_snippets=is_code and code_snippets,
    )
    return AssetTriage(
        asset_id=asset_id,
        batch=batch,
        finding_ids={ref: finding.id for ref, finding in zip(refs, findings, strict=True)},
        cache_keys={
            ref: finding_cache_key(
                finding, model, context_digest=context_digest, prompt_version=prompt_version
            )
            for ref, finding in zip(refs, findings, strict=True)
        },
        prompt_version=prompt_version,
    )


def record_code_egress(
    session: Session,
    org_id: UUID,
    usage: LLMUsage,
    planned: AssetTriage,
    stats: SnippetStats | None,
    *,
    scan_id: UUID,
) -> None:
    """Record what a code batch sent, on its usage row and, with snippets, in the audit log.

    Building block: doesn't commit; the caller commits with the usage row (ADR 0037). Counts
    and a hash of the `<scan_data>` block only: no snippet content is ever stored.
    """
    if stats is None:
        return
    usage.redaction_count = stats.redactions
    if stats.snippet_count == 0:
        return
    usage.code_snippet_count = stats.snippet_count
    usage.code_snippet_chars = stats.snippet_chars
    audit(
        session,
        org_id,
        CODE_SNIPPETS_SENT,
        target_type="scan",
        target_id=str(scan_id),
        details={
            "purpose": TRIAGE_PURPOSE,
            "scan_id": str(scan_id),
            "finding_ids": [str(planned.finding_ids[ref]) for ref in stats.refs_with_snippets],
            "snippet_count": stats.snippet_count,
            "chars": stats.snippet_chars,
            "redactions": stats.redactions,
            "payload_sha256": stats.payload_sha256,
        },
    )


def store_triage(
    session: Session,
    org_id: UUID,
    planned: AssetTriage,
    judgments: Mapping[str, FindingTriage],
    *,
    config: LLMConfig,
    triaged_at: datetime,
) -> int:
    """Write each judgment to its finding's `ai_triage`; returns how many were written.

    Building block: doesn't commit. Only `ai_triage` changes: the AI never touches a finding's
    status, severity or confidence (AGENTS.md rule 7). Refs outside the batch are ignored.
    """
    written = 0
    for ref, judgment in judgments.items():
        finding_id = planned.finding_ids.get(ref)
        finding = None if finding_id is None else get_scoped(session, Finding, finding_id, org_id)
        if finding is None:
            continue
        finding.ai_triage = StoredTriage.from_judgment(
            judgment,
            prompt_version=planned.prompt_version,
            config=config,
            cache_key=planned.cache_keys[ref],
            triaged_at=triaged_at,
            code_snippets=(
                planned.batch.code_snippets if is_code_asset(planned.batch.asset_type) else None
            ),
        ).model_dump(mode="json")
        written += 1
    return written


def stored_triage(finding: Finding) -> StoredTriage | None:
    """The finding's stored judgment, or None when it has none or it doesn't validate."""
    if finding.ai_triage is None:
        return None
    try:
        return StoredTriage.model_validate(finding.ai_triage)
    except ValidationError:
        return None


def _job_task(
    session: Session,
    org_id: UUID,
    scan_id: UUID,
    *,
    stage: str,
    task_name: str,
    asset_id: UUID | None = None,
) -> JobTask:
    # The scan lock is held: a redelivered coordinator finds and reuses the same rows.
    row = session.scalars(
        scoped(Job, org_id).where(
            Job.scan_id == scan_id, Job.stage == stage, Job.asset_id == asset_id
        )
    ).one_or_none()
    if row is None:
        row = jobs.record_job(
            session, org_id=org_id, scan_id=scan_id, stage=stage, asset_id=asset_id
        )
    return JobTask(task_name, org_id, row.id)


def _scan_of(session: Session, org_id: UUID, job_id: UUID) -> UUID:
    job = get_scoped(session, Job, job_id, org_id)
    if job is None or job.scan_id is None:
        raise JobNotFound(str(job_id))
    return job.scan_id


def _close_queued(
    session: Session,
    org_id: UUID,
    scan_id: UUID,
    stages: tuple[str, ...],
    status: JobStatus,
    *,
    error: str | None,
) -> None:
    for row in session.scalars(
        scoped(Job, org_id).where(
            Job.scan_id == scan_id, Job.stage.in_(stages), Job.status == JobStatus.QUEUED
        )
    ):
        row.status = status
        row.error = error
        row.finished_at = func.now()


def _untriaged(
    session: Session,
    org_id: UUID,
    scan_id: UUID,
    *,
    model: str,
    include_info: bool,
    asset_id: UUID | None = None,
    code_snippets: bool = False,
) -> list[Finding]:
    # "This scan observed it" is its observation row, never `Finding.last_seen_scan_id`, which
    # overlapping scans move (ADR 0027).
    query = (
        scoped(Finding, org_id)
        .join(
            FindingObservation,
            (FindingObservation.finding_id == Finding.id)
            & (FindingObservation.org_id == Finding.org_id),
        )
        .join(Asset, (Asset.id == Finding.asset_id) & (Asset.org_id == Finding.org_id))
        .where(
            FindingObservation.scan_id == scan_id,
            FindingObservation.suppressed.is_(False),
            Finding.status.in_(ACTIVE_STATUSES),
            Finding.suppressed.is_(False),
        )
        .add_columns(Asset.type)
    )
    if not include_info:
        query = query.where(Finding.severity != Severity.INFO)
    if asset_id is not None:
        query = query.where(Finding.asset_id == asset_id)
    candidates = [(finding, asset_type) for finding, asset_type in session.execute(query).all()]
    digests = asset_context_digests(
        session, org_id, [finding.asset_id for finding, _ in candidates]
    )
    code_digest = code_context_digest(code_snippets)
    findings = [
        finding
        for finding, asset_type in candidates
        if not _is_current(
            finding,
            model,
            context_digest=code_digest
            if is_code_asset(asset_type)
            else digests.get(finding.asset_id),
            prompt_version=prompt_version_for(asset_type),
        )
    ]
    return sorted(
        findings,
        key=lambda finding: (finding.asset_id, -SEVERITY_RANK[finding.severity], finding.id),
    )


def _is_current(
    finding: Finding,
    model: str,
    *,
    context_digest: str | None = None,
    prompt_version: str = TRIAGE_PROMPT_VERSION,
) -> bool:
    stored = stored_triage(finding)
    return stored is not None and stored.cache_key == finding_cache_key(
        finding, model, context_digest=context_digest, prompt_version=prompt_version
    )


def finding_cache_key(
    finding: Finding,
    model: str,
    *,
    context_digest: str | None = None,
    prompt_version: str = TRIAGE_PROMPT_VERSION,
) -> str:
    """The cache key a judgment of `finding` by `model` with `prompt_version` answers.

    Read from the finding's own columns (plus the optional URL website, binary, or repository
    code context digest). Repository findings use `triage/v3`, binary findings use `triage/v4`,
    everything else `triage/v2`.
    """
    return triage_cache_key(
        prompt_version, model, _cache_input(finding, context_digest=context_digest)
    )


def triage_is_stale(
    finding: Finding, stored: StoredTriage, *, context_digest: str | None = None
) -> bool:
    """Whether `finding` (or its URL website / binary context) changed since `stored` judged it.

    The key is rebuilt with the judgment's own prompt version and model: a newer prompt or
    model schedules a new judgment but doesn't make this one wrong about the finding. Historical
    `triage/v1` judgments did not incorporate `web_context`, so `context_digest` is ignored for
    `triage/v1`. `triage/v2` (URL) and `triage/v4` (binary) compare against their respective
    context digests. A stale judgment is shown marked as outdated until a new run replaces it,
    since that run may be skipped or fail. A `triage/v3` (repository) judgment is rebuilt with the
    snippet setting it was made with: the org changing that setting schedules a new judgment
    but doesn't make this one wrong about the finding.
    """
    if stored.prompt_version == TRIAGE_CODE_PROMPT_VERSION:
        effective_digest: str | None = code_context_digest(bool(stored.code_snippets))
    elif stored.prompt_version == "triage/v1":
        effective_digest = None
    else:
        effective_digest = context_digest
    current = triage_cache_key(
        stored.prompt_version, stored.model, _cache_input(finding, context_digest=effective_digest)
    )
    return stored.cache_key != current


def _cache_input(finding: Finding, *, context_digest: str | None = None) -> TriageCacheInput:
    return TriageCacheInput(
        fingerprint=finding.fingerprint,
        evidence_digest=finding.evidence_digest,
        severity=finding.severity,
        confidence=finding.confidence,
        title=finding.title,
        description=finding.description,
        context_digest=context_digest,
    )


_PRIORITY_WEB_HEADERS = (
    "server",
    "x-powered-by",
    "x-generator",
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "cache-control",
    "content-type",
    "location",
)


def _select_web_headers(raw_headers: object) -> dict[str, str]:
    if not isinstance(raw_headers, Mapping):
        return {}
    by_lower: dict[str, tuple[str, str]] = {}
    for k, v in raw_headers.items():
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        if is_excluded_context_header(k):
            continue
        lowered = k.strip().lower()
        by_lower.setdefault(lowered, (lowered, v))
    ordered_keys = [key for key in _PRIORITY_WEB_HEADERS if key in by_lower]
    ordered_keys.extend(sorted(key for key in by_lower if key not in _PRIORITY_WEB_HEADERS))
    return {by_lower[key][0]: by_lower[key][1] for key in ordered_keys[:MAX_WEB_CONTEXT_HEADERS]}


def _extract_technologies(raw_techs: object) -> tuple[WebTechnology, ...]:
    if not isinstance(raw_techs, list):
        return ()
    techs: list[WebTechnology] = []
    for item in raw_techs:
        if not isinstance(item, Mapping):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        raw_version = item.get("version")
        version = raw_version if isinstance(raw_version, str) and raw_version.strip() else None
        raw_categories = item.get("categories")
        categories = (
            tuple(cat for cat in raw_categories if isinstance(cat, str) and cat.strip())
            if isinstance(raw_categories, list)
            else ()
        )
        techs.append(WebTechnology(name=name, version=version, categories=categories))
        if len(techs) >= MAX_WEB_CONTEXT_TECHNOLOGIES:
            break
    return tuple(techs)


def url_context_digests(
    session: Session, org_id: UUID, asset_ids: Sequence[UUID]
) -> dict[UUID, str]:
    """Return normalized ``web_context_digest`` per active URL asset in ``asset_ids``.

    Returns empty immediately when none of the referenced assets are ``AssetType.URL`` so
    domain/subdomain lookups pay zero extra sibling queries.
    """
    unique_ids = tuple(dict.fromkeys(asset_ids))
    if not unique_ids:
        return {}
    url_assets = session.scalars(
        scoped(Asset, org_id).where(Asset.id.in_(unique_ids), Asset.type == AssetType.URL)
    ).all()
    if not url_assets:
        return {}
    active = session.scalars(
        scoped(Finding, org_id).where(
            Finding.asset_id.in_([asset.id for asset in url_assets]),
            Finding.status.in_(ACTIVE_STATUSES),
        )
    ).all()
    by_asset: defaultdict[UUID, list[Finding]] = defaultdict(list)
    for finding in active:
        by_asset[finding.asset_id].append(finding)
    return {
        asset.id: web_context_digest(
            _web_context_from_rows(
                asset,
                by_asset[asset.id],
                exclude_ids=set(),
                max_other_findings=MAX_WEB_CONTEXT_DIGEST_FINDINGS,
            )
        )
        for asset in url_assets
    }


def _web_context_from_rows(
    asset: Asset,
    active_findings: Sequence[Finding],
    *,
    exclude_ids: set[UUID],
    max_other_findings: int = MAX_OTHER_FINDINGS,
) -> WebContext:
    host = (urlsplit(asset.value).hostname or "").rstrip(".").lower()
    details = asset.details if isinstance(asset.details, Mapping) else {}
    raw_web = details.get("web")
    web = raw_web if isinstance(raw_web, Mapping) else {}

    raw_status = web.get("status_code")
    status_code = (
        raw_status if isinstance(raw_status, int) and not isinstance(raw_status, bool) else None
    )
    raw_title = web.get("title")
    title = raw_title if isinstance(raw_title, str) else ""
    raw_content_type = web.get("content_type")
    content_type = raw_content_type if isinstance(raw_content_type, str) else ""
    headers = _select_web_headers(web.get("headers"))
    technologies = _extract_technologies(details.get("technologies"))

    other = sorted(
        (finding for finding in active_findings if finding.id not in exclude_ids),
        key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.location, f.title, f.id),
    )[:max_other_findings]
    return WebContext(
        host=host,
        host_hints=extract_host_hints(host),
        status_code=status_code,
        title=title,
        content_type=content_type,
        headers=headers,
        technologies=technologies,
        other_findings=tuple(
            RelatedFinding(
                rule_id=f.rule_id,
                title=f.title,
                severity=f.severity,
                location=f.location,
            )
            for f in other
        ),
    )


def asset_context_digests(
    session: Session, org_id: UUID, asset_ids: Sequence[UUID]
) -> dict[UUID, str]:
    """Return context digests for active URL and binary assets in ``asset_ids``.

    Short-circuits in one query so domain, subdomain, IP, and repository lookups pay zero
    extra sibling queries.
    """
    unique_ids = tuple(dict.fromkeys(asset_ids))
    if not unique_ids:
        return {}
    context_assets = session.scalars(
        scoped(Asset, org_id).where(
            Asset.id.in_(unique_ids),
            Asset.type.in_((AssetType.URL, AssetType.BINARY)),
        )
    ).all()
    if not context_assets:
        return {}
    active = session.scalars(
        scoped(Finding, org_id).where(
            Finding.asset_id.in_([asset.id for asset in context_assets]),
            Finding.status.in_(ACTIVE_STATUSES),
        )
    ).all()
    by_asset: defaultdict[UUID, list[Finding]] = defaultdict(list)
    for finding in active:
        by_asset[finding.asset_id].append(finding)
    digests: dict[UUID, str] = {}
    for asset in context_assets:
        if asset.type is AssetType.URL:
            digests[asset.id] = web_context_digest(
                _web_context_from_rows(
                    asset,
                    by_asset[asset.id],
                    exclude_ids=set(),
                    max_other_findings=MAX_WEB_CONTEXT_DIGEST_FINDINGS,
                )
            )
        elif asset.type is AssetType.BINARY:
            digests[asset.id] = binary_context_digest(
                _binary_context_from_rows(
                    asset,
                    by_asset[asset.id],
                    exclude_ids=set(),
                    max_other_findings=MAX_BINARY_CONTEXT_DIGEST_FINDINGS,
                )
            )
    return digests


def binary_context_digests(
    session: Session, org_id: UUID, asset_ids: Sequence[UUID]
) -> dict[UUID, str]:
    """Return normalized ``binary_context_digest`` per active binary asset in ``asset_ids``."""
    unique_ids = tuple(dict.fromkeys(asset_ids))
    if not unique_ids:
        return {}
    binary_assets = session.scalars(
        scoped(Asset, org_id).where(Asset.id.in_(unique_ids), Asset.type == AssetType.BINARY)
    ).all()
    if not binary_assets:
        return {}
    active = session.scalars(
        scoped(Finding, org_id).where(
            Finding.asset_id.in_([asset.id for asset in binary_assets]),
            Finding.status.in_(ACTIVE_STATUSES),
        )
    ).all()
    by_asset: defaultdict[UUID, list[Finding]] = defaultdict(list)
    for finding in active:
        by_asset[finding.asset_id].append(finding)
    return {
        asset.id: binary_context_digest(
            _binary_context_from_rows(
                asset,
                by_asset[asset.id],
                exclude_ids=set(),
                max_other_findings=MAX_BINARY_CONTEXT_DIGEST_FINDINGS,
            )
        )
        for asset in binary_assets
    }


_BINARY_PLATFORM_BY_FORMAT = {
    "elf": "linux",
    "pe": "windows",
    "macho": "macos",
    "macho_fat": "macos",
    "apk": "android",
    "ipa": "ios",
}
_BINARY_FORMAT_HINT_MAP = {
    "elf": "elf",
    "pe": "pe",
    "macho": "macho",
    "macho_fat": "macho_fat",
    "apk": "apk",
    "ipa": "ipa",
}
_PRIORITY_ANDROID_PERMS = frozenset(
    {
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.ACCESS_WIFI_STATE",
        "android.permission.CHANGE_NETWORK_STATE",
        "android.permission.CHANGE_WIFI_STATE",
    }
)
_IOS_NET_FRAMEWORK_MARKERS = (
    "alamofire",
    "afnetworking",
    "starscream",
    "moya",
    "grpc",
    "cfnetwork",
)


def _str_list(raw: object) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [item.strip() for item in raw if isinstance(item, str) and item.strip()]


def _opt_str(raw: object) -> str | None:
    return raw.strip() if isinstance(raw, str) and raw.strip() else None


def _opt_int(raw: object) -> int | None:
    return raw if isinstance(raw, int) and not isinstance(raw, bool) else None


def _compact_hardening(raw: object) -> dict[str, object]:
    if not isinstance(raw, Mapping):
        return {}
    out: dict[str, object] = {}
    for key, value in raw.items():
        if not isinstance(key, str):
            continue
        if isinstance(value, bool | str) or (
            isinstance(value, int) and not isinstance(value, bool)
        ):
            out[key] = value
        elif isinstance(value, list):
            items = [item for item in value if isinstance(item, str) and item.strip()][:5]
            if items:
                out[key] = items
    return out


def _extract_binary_slices_and_libs(
    binary_map: Mapping[str, Any],
) -> tuple[tuple[BinarySliceSummary, ...], tuple[str, ...]]:
    raw_slices = binary_map.get("slices")
    if not isinstance(raw_slices, list):
        return (), ()
    slices: list[BinarySliceSummary] = []
    lib_set: set[str] = set()
    for item in raw_slices:
        if not isinstance(item, Mapping):
            continue
        if len(slices) < MAX_BINARY_SLICES:
            bitness = _opt_int(item.get("bitness")) or 0
            slices.append(
                BinarySliceSummary(
                    format=_opt_str(item.get("format")) or "",
                    arch=_opt_str(item.get("arch")) or "",
                    bitness=bitness,
                    file_type=_opt_str(item.get("file_type")) or "",
                    abi=_opt_str(item.get("abi")),
                    path=_opt_str(item.get("path")),
                    stripped=item.get("stripped") is True,
                    signed=item.get("signed") is True,
                    hardening=_compact_hardening(item.get("hardening")),
                )
            )
        for lib in _str_list(item.get("libraries")):
            lib_set.add(lib)
    ordered_libs = sorted(
        lib_set, key=lambda lib: (not is_binary_network_library(lib), lib.lower())
    )
    return tuple(slices), tuple(ordered_libs[:MAX_BINARY_LIBRARIES])


def _extract_binary_components(details: Mapping[str, Any]) -> tuple[BinaryComponent, ...]:
    raw_comps = details.get("components")
    if not isinstance(raw_comps, list):
        return ()
    components: list[BinaryComponent] = []
    for item in raw_comps:
        if not isinstance(item, Mapping):
            continue
        name = _opt_str(item.get("name"))
        if name is None:
            continue
        components.append(
            BinaryComponent(
                name=name,
                version=_opt_str(item.get("version")),
                source=_opt_str(item.get("source")) or "",
                evidence=_opt_str(item.get("evidence")) or "",
            )
        )
        if len(components) >= MAX_BINARY_COMPONENTS:
            break
    return tuple(components)


def _android_signing_summary(raw_signing: object) -> dict[str, object]:
    if not isinstance(raw_signing, Mapping):
        return {}
    summary: dict[str, object] = {}
    if isinstance(raw_signing.get("signed"), bool):
        summary["signed"] = raw_signing["signed"]
    schemes = _str_list(raw_signing.get("schemes"))
    if schemes:
        summary["schemes"] = schemes
    raw_certs = raw_signing.get("certificates")
    if isinstance(raw_certs, list):
        # Keep only booleans; never forward cert subject/issuer/email PII.
        summary["has_debug_cert"] = any(
            isinstance(cert, Mapping) and cert.get("is_debug") is True for cert in raw_certs
        )
        summary["self_signed"] = any(
            isinstance(cert, Mapping) and cert.get("self_signed") is True for cert in raw_certs
        )
    return summary


def _android_mobile_flags(android: Mapping[str, Any]) -> dict[str, object]:
    flags: dict[str, object] = {}
    for key in ("min_sdk", "target_sdk", "effective_target_sdk"):
        val = _opt_int(android.get(key))
        if val is not None:
            flags[key] = val
    for key in ("debuggable", "allow_backup", "uses_cleartext_traffic"):
        raw_flag = android.get(key)
        if isinstance(raw_flag, bool):
            flags[key] = raw_flag
    raw_exported = android.get("exported_components")
    if isinstance(raw_exported, list):
        flags["exported_unprotected_count"] = sum(
            1
            for comp in raw_exported
            if isinstance(comp, Mapping)
            and comp.get("protected") is False
            and comp.get("is_launcher") is not True
        )
    raw_links = android.get("deep_links")
    if isinstance(raw_links, list):
        flags["deep_links_count"] = len(raw_links)
    return flags


def _android_sdk_labels(android_sdks: Mapping[str, Any]) -> tuple[str, ...]:
    raw_sdks = android_sdks.get("sdks")
    if not isinstance(raw_sdks, list):
        return ()
    sdk_entries: list[tuple[tuple[bool, bool, bool, str], str]] = []
    seen_sdks: set[str] = set()
    for sdk in raw_sdks:
        if not isinstance(sdk, Mapping):
            continue
        name = _opt_str(sdk.get("name"))
        if name is None:
            continue
        pkg = _opt_str(sdk.get("package"))
        label = f"{name} ({pkg})" if pkg else name
        if label in seen_sdks:
            continue
        seen_sdks.add(label)
        is_google = is_google_client_sdk(name) or (pkg is not None and is_google_client_sdk(pkg))
        sdk_entries.append(
            (
                (
                    not is_google,
                    sdk.get("vulnerable") is not True,
                    sdk.get("is_tracker") is not True,
                    label.lower(),
                ),
                label,
            )
        )
    sdk_entries.sort(key=lambda pair: pair[0])
    return tuple(label for _, label in sdk_entries[:MAX_BINARY_SDKS])


def _extract_android_context(
    android: Mapping[str, Any], android_sdks: Mapping[str, Any]
) -> tuple[
    str | None,
    str | None,
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
    dict[str, object],
    dict[str, object],
]:
    package_id = _opt_str(android.get("package"))
    version = _opt_str(android.get("version_name")) or _opt_str(android.get("version_code"))
    all_perms = list(dict.fromkeys(_str_list(android.get("permissions"))))
    dangerous = list(dict.fromkeys(_str_list(android.get("dangerous_permissions"))))
    dangerous_set = set(dangerous)
    ordered_perms = sorted(
        all_perms,
        key=lambda perm: (
            perm not in _PRIORITY_ANDROID_PERMS,
            perm not in dangerous_set,
            perm.lower(),
        ),
    )
    return (
        package_id,
        version,
        tuple(ordered_perms[:MAX_BINARY_PERMISSIONS]),
        tuple(dangerous[:MAX_BINARY_PERMISSIONS]),
        _android_sdk_labels(android_sdks),
        _android_signing_summary(android.get("signing")),
        _android_mobile_flags(android),
    )


def _ios_signing_summary(ios: Mapping[str, Any]) -> dict[str, object]:
    summary: dict[str, object] = {}
    raw_mp = ios.get("mobileprovision")
    if isinstance(raw_mp, Mapping):
        profile_type = _opt_str(raw_mp.get("profile_type"))
        if profile_type is not None:
            summary["profile_type"] = profile_type
        if isinstance(raw_mp.get("provisions_all_devices"), bool):
            summary["provisions_all_devices"] = raw_mp["provisions_all_devices"]
    raw_ent = ios.get("entitlements")
    if isinstance(raw_ent, Mapping):
        aps_env = _opt_str(raw_ent.get("aps_environment"))
        if aps_env is not None:
            summary["aps_environment"] = aps_env
    return summary


def _ios_mobile_flags(ios: Mapping[str, Any]) -> dict[str, object]:
    flags: dict[str, object] = {}
    min_os = _opt_str(ios.get("min_os_version"))
    if min_os is not None:
        flags["min_os_version"] = min_os
    raw_ent = ios.get("entitlements")
    if isinstance(raw_ent, Mapping) and isinstance(raw_ent.get("get_task_allow"), bool):
        flags["get_task_allow"] = raw_ent["get_task_allow"]
    raw_ats = ios.get("ats")
    if isinstance(raw_ats, Mapping):
        if isinstance(raw_ats.get("allows_arbitrary_loads"), bool):
            flags["ats_allows_arbitrary_loads"] = raw_ats["allows_arbitrary_loads"]
        raw_exc = raw_ats.get("exception_domains")
        if isinstance(raw_exc, list):
            flags["ats_exception_domains_count"] = len(raw_exc)
    raw_enc = ios.get("encryption")
    if isinstance(raw_enc, Mapping) and isinstance(raw_enc.get("any_encrypted"), bool):
        flags["any_encrypted"] = raw_enc["any_encrypted"]
    if isinstance(ios.get("file_sharing_enabled"), bool):
        flags["file_sharing_enabled"] = ios["file_sharing_enabled"]
    for src_key, dst_key in (
        ("custom_url_schemes", "custom_url_schemes_count"),
        ("associated_domains", "associated_domains_count"),
    ):
        raw_list = ios.get(src_key)
        if isinstance(raw_list, list):
            flags[dst_key] = len(raw_list)
    return flags


def _ios_framework_names(ios: Mapping[str, Any]) -> tuple[str, ...]:
    raw_fws = ios.get("frameworks")
    if not isinstance(raw_fws, list):
        return ()
    fw_entries: list[tuple[tuple[bool, bool, str], str]] = []
    seen_fw: set[str] = set()
    for fw in raw_fws:
        if not isinstance(fw, Mapping):
            continue
        name = _opt_str(fw.get("name"))
        if name is None or name in seen_fw:
            continue
        seen_fw.add(name)
        lowered = name.lower()
        fw_entries.append(
            (
                (
                    not is_google_client_sdk(lowered),
                    not any(marker in lowered for marker in _IOS_NET_FRAMEWORK_MARKERS),
                    lowered,
                ),
                name,
            )
        )
    fw_entries.sort(key=lambda pair: pair[0])
    return tuple(name for _, name in fw_entries[:MAX_BINARY_SDKS])


def _extract_ios_context(
    ios: Mapping[str, Any],
) -> tuple[str | None, str | None, tuple[str, ...], dict[str, object], dict[str, object]]:
    package_id = _opt_str(ios.get("bundle_id"))
    version = _opt_str(ios.get("short_version")) or _opt_str(ios.get("version"))
    return (
        package_id,
        version,
        _ios_framework_names(ios),
        _ios_signing_summary(ios),
        _ios_mobile_flags(ios),
    )


def _binary_context_from_rows(
    asset: Asset,
    active_findings: Sequence[Finding],
    *,
    exclude_ids: set[UUID],
    max_other_findings: int = MAX_OTHER_FINDINGS,
) -> BinaryContext:
    details = asset.details if isinstance(asset.details, Mapping) else {}
    raw_binary = details.get("binary")
    binary_map = raw_binary if isinstance(raw_binary, Mapping) else {}
    raw_upload = details.get("upload")
    upload_map = raw_upload if isinstance(raw_upload, Mapping) else {}
    raw_android = details.get("android")
    android_map = raw_android if isinstance(raw_android, Mapping) else None
    raw_android_sdks = details.get("android_sdks")
    android_sdks_map = raw_android_sdks if isinstance(raw_android_sdks, Mapping) else {}
    raw_ios = details.get("ios")
    ios_map = raw_ios if isinstance(raw_ios, Mapping) else None

    fmt = _opt_str(binary_map.get("format"))
    if fmt is not None:
        fmt = fmt.lower()
    elif android_map is not None:
        fmt = "apk"
    elif ios_map is not None:
        fmt = "ipa"
    else:
        hint = _opt_str(upload_map.get("format_hint"))
        fmt = _BINARY_FORMAT_HINT_MAP.get(hint.lower(), "unknown") if hint else "unknown"
    platform = _BINARY_PLATFORM_BY_FORMAT.get(fmt, "unknown")
    filename = _opt_str(upload_map.get("filename")) or ""

    slices, libraries = _extract_binary_slices_and_libs(binary_map)
    components = _extract_binary_components(details)

    package_id: str | None = None
    version: str | None = None
    permissions: tuple[str, ...] = ()
    dangerous_permissions: tuple[str, ...] = ()
    sdks: tuple[str, ...] = ()
    signing_summary: dict[str, object] = {}
    mobile_flags: dict[str, object] = {}

    if android_map is not None:
        (
            package_id,
            version,
            permissions,
            dangerous_permissions,
            sdks,
            signing_summary,
            mobile_flags,
        ) = _extract_android_context(android_map, android_sdks_map)
    elif ios_map is not None:
        package_id, version, sdks, signing_summary, mobile_flags = _extract_ios_context(ios_map)

    other = sorted(
        (finding for finding in active_findings if finding.id not in exclude_ids),
        key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.location, f.title, f.id),
    )[:max_other_findings]
    # Derive hints from ALL active findings so app_hints stay stable across batches and digests.
    all_rule_ids = tuple(sorted({finding.rule_id for finding in active_findings}))
    app_hints, build_hints = extract_binary_hints(
        fmt=fmt,
        slices=slices,
        libraries=libraries,
        components=components,
        permissions=permissions,
        dangerous_permissions=dangerous_permissions,
        sdks=sdks,
        signing_summary=signing_summary,
        mobile_flags=mobile_flags,
        filename=filename,
        rule_ids=all_rule_ids,
    )
    return BinaryContext(
        format=fmt,
        platform=platform,
        filename=filename,
        package_id=package_id,
        version=version,
        app_hints=app_hints,
        build_hints=build_hints,
        slices=slices,
        libraries=libraries,
        components=components,
        permissions=permissions,
        dangerous_permissions=dangerous_permissions,
        sdks=sdks,
        signing_summary=signing_summary,
        mobile_flags=mobile_flags,
        other_findings=tuple(
            RelatedFinding(
                rule_id=f.rule_id,
                title=f.title,
                severity=f.severity,
                location=f.location,
            )
            for f in other
        ),
    )


def _latest_evidence(
    session: Session, org_id: UUID, finding_ids: Sequence[UUID]
) -> dict[UUID, tuple[TriageEvidence, ...]]:
    rows = session.scalars(
        scoped(Evidence, org_id)
        .where(Evidence.finding_id.in_(finding_ids))
        .order_by(Evidence.finding_id, Evidence.captured_at.desc(), Evidence.id.desc())
    )
    grouped: defaultdict[UUID, list[TriageEvidence]] = defaultdict(list)
    for row in rows:
        if len(grouped[row.finding_id]) < EVIDENCE_ITEMS_PER_FINDING:
            grouped[row.finding_id].append(TriageEvidence(row.kind, row.data))
    return {finding_id: tuple(items) for finding_id, items in grouped.items()}

"""Cross-module risk chains and org-level exposure summary orchestration (#111).

`run_org_risk_chains` is the `ai.org_risk_chains` job use case and commits;
`build_org_risk_chains_input` and `stored_org_exposure_summary` are read-only building blocks.
Every query is tenant-scoped by `org_id`, and findings/assets/scans are never mutated.
"""

from collections.abc import Mapping
from datetime import UTC, datetime
from uuid import UUID

import structlog
from pydantic import ValidationError
from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, aliased

from attacksurf.ai.factory import build_provider
from attacksurf.ai.risk_chains import (
    MAX_CHAIN_TECHNOLOGIES,
    ORG_RISK_CHAINS_PROMPT_VERSION,
    ORG_RISK_CHAINS_PURPOSE,
    ChainAssetInput,
    ChainCandidateInput,
    ChainEdgeInput,
    ChainFindingInput,
    ChainFindingTriage,
    OrgRiskChainsInput,
    prepare_org_risk_chains,
    send_prepared_org_risk_chains,
    validate_org_risk_chains,
)
from attacksurf.ai.schemas import (
    FalsePositiveLikelihood,
    StoredOrgExposureSummary,
    TriagePriority,
)
from attacksurf.config import Settings
from attacksurf.domain.assets import BINARY_PREFIX, AssetType
from attacksurf.domain.findings import ACTIVE_STATUSES
from attacksurf.domain.jobs import JobNotFound, TaskQueue
from attacksurf.domain.llm import LLMError, LLMUnavailable
from attacksurf.domain.net import DnsResolver
from attacksurf.domain.risk_chains import (
    CHAIN_RELATION_KINDS,
    CandidateChainGroup,
    GraphAsset,
    GraphEdge,
    GraphFinding,
    finding_module,
    group_candidate_chains,
)
from attacksurf.domain.scans import JobStatus
from attacksurf.infra.db.models import (
    Asset,
    AssetRelation,
    Finding,
    Job,
    Org,
    OrgExposureSummary,
    OrgSettings,
)
from attacksurf.infra.db.tenancy import get_scoped, scoped
from attacksurf.services import jobs, org_settings
from attacksurf.services.llm_usage import record_llm_usage
from attacksurf.services.triage import asset_context_digests, stored_triage, triage_is_stale

ORG_RISK_CHAINS_STAGE = "org_risk_chains"
ORG_RISK_CHAINS_TASK_NAME = "ai.org_risk_chains"

_PRIORITY_RANK = {priority: index for index, priority in enumerate(TriagePriority)}
_SHORT_DIGEST = 12
log = structlog.get_logger(__name__)


def asset_display_name(asset: Asset) -> str:
    """Safe display name for an asset (never certificate subject/issuer/team/profile UUIDs)."""
    details = asset.details if isinstance(asset.details, Mapping) else {}
    if asset.type is AssetType.REPO:
        upload = details.get("upload")
        filename = upload.get("filename") if isinstance(upload, Mapping) else None
        if isinstance(filename, str) and filename.strip():
            return filename.strip()
        return asset.value
    if asset.type is AssetType.BINARY:
        digest = asset.value.removeprefix(BINARY_PREFIX)[:_SHORT_DIGEST]
        android = details.get("android")
        ios = details.get("ios")
        upload = details.get("upload")
        pkg = android.get("package") if isinstance(android, Mapping) else None
        bundle = ios.get("bundle_id") if isinstance(ios, Mapping) else None
        filename = upload.get("filename") if isinstance(upload, Mapping) else None
        for label in (pkg, bundle, filename):
            if isinstance(label, str) and label.strip():
                return f"{label.strip()} ({digest})"
        return f"{BINARY_PREFIX}{digest}"
    return asset.value


def _extract_web_technologies(asset: Asset) -> tuple[str, ...]:
    if asset.type is not AssetType.URL or not isinstance(asset.details, Mapping):
        return ()
    raw_techs = asset.details.get("technologies")
    if not isinstance(raw_techs, list):
        return ()
    techs: list[str] = []
    for item in raw_techs:
        if not isinstance(item, Mapping):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        version = item.get("version")
        label = (
            f"{name.strip()} {version.strip()}"
            if isinstance(version, str) and version.strip()
            else name.strip()
        )
        if label not in techs:
            techs.append(label)
        if len(techs) >= MAX_CHAIN_TECHNOLOGIES:
            break
    return tuple(techs)


def build_org_risk_chains_input(session: Session, org_id: UUID) -> OrgRiskChainsInput:
    """Assemble deterministic candidate risk-chain groups for `org_id` (read-only, no AI)."""
    from_asset = aliased(Asset)
    to_asset = aliased(Asset)
    edge_rows = session.execute(
        scoped(AssetRelation, org_id)
        .join(
            from_asset,
            (from_asset.id == AssetRelation.from_asset_id) & (from_asset.org_id == org_id),
        )
        .join(
            to_asset,
            (to_asset.id == AssetRelation.to_asset_id) & (to_asset.org_id == org_id),
        )
        .where(
            AssetRelation.kind.in_(CHAIN_RELATION_KINDS),
            from_asset.is_active.is_(True),
            to_asset.is_active.is_(True),
        )
        .with_only_columns(
            AssetRelation.from_asset_id,
            AssetRelation.to_asset_id,
            AssetRelation.kind,
        )
    ).all()
    if not edge_rows:
        return OrgRiskChainsInput(candidates=())

    connected_ids: set[UUID] = set()
    graph_edges: list[GraphEdge] = []
    for from_id, to_id, kind in edge_rows:
        connected_ids.add(from_id)
        connected_ids.add(to_id)
        graph_edges.append(GraphEdge(from_asset_id=from_id, to_asset_id=to_id, kind=kind))

    asset_rows = session.scalars(
        scoped(Asset, org_id).where(Asset.id.in_(connected_ids), Asset.is_active.is_(True))
    ).all()
    assets_by_id = {asset.id: asset for asset in asset_rows}
    graph_assets = [
        GraphAsset(
            asset_id=asset.id,
            asset_type=asset.type,
            display_name=asset_display_name(asset),
            canonical_value=asset.value,
            web_technologies=_extract_web_technologies(asset),
        )
        for asset in asset_rows
    ]

    finding_rows = session.scalars(
        scoped(Finding, org_id).where(
            Finding.asset_id.in_(assets_by_id.keys()),
            Finding.status.in_(ACTIVE_STATUSES),
            Finding.suppressed.is_(False),
        )
    ).all()
    if not finding_rows:
        return OrgRiskChainsInput(candidates=())

    digests = asset_context_digests(session, org_id, [finding.asset_id for finding in finding_rows])
    graph_findings: list[GraphFinding] = []
    for finding in finding_rows:
        asset = assets_by_id[finding.asset_id]
        triage = stored_triage(finding)
        current_triage = (
            triage
            if triage is not None
            and not triage_is_stale(finding, triage, context_digest=digests.get(finding.asset_id))
            else None
        )
        graph_findings.append(
            GraphFinding(
                finding_id=finding.id,
                asset_id=finding.asset_id,
                module=finding_module(finding.rule_id, asset.type),
                rule_id=finding.rule_id,
                title=finding.title,
                severity=finding.severity,
                location=finding.location or "",
                priority_rank=(
                    _PRIORITY_RANK[current_triage.priority] if current_triage is not None else 99
                ),
                adjusted_severity=(
                    current_triage.adjusted_severity if current_triage is not None else None
                ),
                false_positive_likelihood=(
                    current_triage.false_positive_likelihood.value
                    if current_triage is not None
                    else None
                ),
                rationale=current_triage.rationale if current_triage is not None else "",
                likely_test_or_example=(
                    current_triage.likely_test_or_example if current_triage is not None else None
                ),
                dev_dependency_only=(
                    current_triage.dev_dependency_only if current_triage is not None else None
                ),
            )
        )

    groups = group_candidate_chains(graph_assets, graph_edges, graph_findings)
    return _assign_refs(groups)


def _assign_refs(groups: tuple[CandidateChainGroup, ...]) -> OrgRiskChainsInput:
    """Assign globally unique, deterministic `A1..An`, `F1..Fm`, and `C1..Ck` refs."""
    next_asset = 1
    next_finding = 1
    candidates: list[ChainCandidateInput] = []
    for idx, group in enumerate(groups, start=1):
        asset_ref_by_id: dict[UUID, str] = {}
        asset_inputs: list[ChainAssetInput] = []
        for asset in group.assets:
            ref = f"A{next_asset}"
            next_asset += 1
            asset_ref_by_id[asset.asset_id] = ref
            asset_inputs.append(
                ChainAssetInput(
                    ref=ref,
                    asset_id=asset.asset_id,
                    asset_type=asset.asset_type,
                    name=asset.display_name,
                    technologies=asset.web_technologies,
                )
            )
        edge_inputs = tuple(
            ChainEdgeInput(
                from_ref=asset_ref_by_id[edge.from_asset_id],
                to_ref=asset_ref_by_id[edge.to_asset_id],
                kind=edge.kind,
            )
            for edge in group.edges
        )
        finding_inputs: list[ChainFindingInput] = []
        for finding in group.findings:
            ref = f"F{next_finding}"
            next_finding += 1
            triage_input = (
                ChainFindingTriage(
                    priority=TriagePriority(list(TriagePriority)[finding.priority_rank]),
                    adjusted_severity=finding.adjusted_severity,
                    false_positive_likelihood=FalsePositiveLikelihood(
                        finding.false_positive_likelihood
                    ),
                    rationale=finding.rationale,
                    likely_test_or_example=finding.likely_test_or_example,
                    dev_dependency_only=finding.dev_dependency_only,
                )
                if finding.adjusted_severity is not None
                and finding.false_positive_likelihood is not None
                and finding.priority_rank < len(TriagePriority)
                else None
            )
            finding_inputs.append(
                ChainFindingInput(
                    ref=ref,
                    finding_id=finding.finding_id,
                    asset_ref=asset_ref_by_id[finding.asset_id],
                    asset_id=finding.asset_id,
                    module=finding.module,
                    rule_id=finding.rule_id,
                    title=finding.title,
                    severity=finding.severity,
                    location=finding.location,
                    triage=triage_input,
                )
            )
        candidates.append(
            ChainCandidateInput(
                candidate_id=f"C{idx}",
                modules=group.modules,
                assets=tuple(asset_inputs),
                edges=edge_inputs,
                findings=tuple(finding_inputs),
            )
        )
    return OrgRiskChainsInput(candidates=tuple(candidates))


def stored_org_exposure_summary(
    row: OrgExposureSummary | None,
) -> StoredOrgExposureSummary | None:
    """Validate and return the org's stored exposure summary, or None when absent/invalid."""
    if row is None or not isinstance(row.summary, Mapping):
        return None
    try:
        return StoredOrgExposureSummary.model_validate(row.summary)
    except ValidationError:
        return None


def _effective_model(session: Session, org_id: UUID, settings: Settings) -> str | None:
    """Return the active LLM model name for `org_id` without key decryption or DNS."""
    row = session.scalars(scoped(OrgSettings, org_id)).one_or_none()
    if row is not None:
        if not row.ai_enabled:
            return None
        if row.api_key_ciphertext is not None:
            return row.model
    if settings.llm_api_key is None:
        return None
    return settings.llm_model


def _finish_job_and_read_refresh(
    session: Session,
    org_id: UUID,
    job_id: UUID,
    *,
    status: JobStatus,
    error: str | None = None,
) -> tuple[bool, bool]:
    """Finish `job_id` under `Org` -> `Job` locks; return `(refresh_requested, refresh_force)`."""
    session.execute(select(Org.id).where(Org.id == org_id).with_for_update())
    locked = session.scalars(
        scoped(Job, org_id).where(Job.id == job_id).with_for_update(),
        execution_options={"populate_existing": True},
    ).one_or_none()
    if locked is None:
        raise JobNotFound(str(job_id))
    params = locked.parameters or {}
    refresh_requested = bool(params.get("refresh_requested"))
    refresh_force = bool(params.get("refresh_force"))
    if locked.status not in jobs.FINISHED:
        locked.status = status
        locked.error = error
        locked.finished_at = func.now()
    return refresh_requested, refresh_force


def _queue_followup_org_risk_chains(
    session: Session,
    queue: TaskQueue,
    org_id: UUID,
    settings: Settings,
    *,
    force: bool,
) -> None:
    """Queue a follow-up analysis best-effort so a broker blip never fails a completed job."""
    try:
        model = _effective_model(session, org_id, settings)
        if not force and model is None:
            return
        queue_org_risk_chains(session, queue, org_id, force=force, model=model)
    except Exception as exc:
        log.warning(
            "follow-up org risk chains not queued",
            org_id=str(org_id),
            error=jobs.describe_error(exc),
        )


def queue_org_risk_chains(
    session: Session,
    queue: TaskQueue,
    org_id: UUID,
    *,
    force: bool = False,
    model: str | None = None,
) -> Job | None:
    """Queue `ai.org_risk_chains` for `org_id`, coalescing with any in-flight job.

    Acquires an org-level row lock before checking for an active job so concurrent post-scan
    triggers serialize instead of creating duplicate jobs. When `force=False` (automatic trigger),
    skips queuing if there are no candidates (and no stale stored summary) or if `graph_digest`,
    `prompt_version`, and `model` all match the stored summary; when `model` is omitted the cache
    check is deferred to the worker. Broker errors are swallowed for automatic triggers and
    propagate for manual refreshes (`force=True`).
    """
    if session.scalar(select(Org.id).where(Org.id == org_id).with_for_update()) is None:
        session.rollback()
        return None

    existing_job = session.scalars(
        scoped(Job, org_id)
        .where(
            Job.scan_id.is_(None),
            Job.stage == ORG_RISK_CHAINS_STAGE,
            Job.status.in_((JobStatus.QUEUED, JobStatus.RUNNING)),
        )
        .order_by(Job.created_at.desc(), Job.id.desc())
        .limit(1)
        .with_for_update(),
        execution_options={"populate_existing": True},
    ).first()
    if existing_job is not None:
        if existing_job.status is JobStatus.RUNNING:
            params = dict(existing_job.parameters or {})
            params["refresh_requested"] = True
            if force:
                params["refresh_force"] = True
            existing_job.parameters = params
        elif force and not (existing_job.parameters or {}).get("force"):
            existing_job.parameters = {**(existing_job.parameters or {}), "force": True}
        session.commit()
        return existing_job

    if not force:
        chain_input = build_org_risk_chains_input(session, org_id)
        existing_row = session.scalars(scoped(OrgExposureSummary, org_id)).one_or_none()
        if not chain_input.candidates and existing_row is None:
            session.rollback()
            return None
        if chain_input.candidates and existing_row is not None and model is not None:
            prepared = prepare_org_risk_chains(chain_input)
            stored = stored_org_exposure_summary(existing_row)
            if (
                stored is not None
                and existing_row.graph_digest == prepared.graph_digest
                and stored.prompt_version == ORG_RISK_CHAINS_PROMPT_VERSION
                and stored.model == model
            ):
                session.rollback()
                return None

    parameters = {"force": True} if force else None
    try:
        return jobs.create_job(
            session,
            queue,
            org_id=org_id,
            scan_id=None,
            stage=ORG_RISK_CHAINS_STAGE,
            task_name=ORG_RISK_CHAINS_TASK_NAME,
            parameters=parameters,
        )
    except Exception as exc:
        session.rollback()
        if force:
            raise
        log.warning(
            "org risk chains not queued",
            org_id=str(org_id),
            error=jobs.describe_error(exc),
        )
        return None


def run_org_risk_chains(
    session: Session,
    org_id: UUID,
    job_id: UUID,
    settings: Settings,
    *,
    retry_allowed: bool,
    queue: TaskQueue | None = None,
    resolver: DnsResolver | None = None,
    now: datetime | None = None,
) -> None:
    """The `ai.org_risk_chains` job: rank/explain cross-module chains and store org summary.

    Never creates, modifies, or closes findings, assets, or scans.
    """
    job = get_scoped(session, Job, job_id, org_id)
    if job is None:
        raise JobNotFound(str(job_id))
    params = job.parameters or {}
    force = bool(params.get("force") or params.get("refresh_force"))

    chain_input = build_org_risk_chains_input(session, org_id)
    if not chain_input.candidates:
        refresh_requested, _ = _finish_job_and_read_refresh(
            session,
            org_id,
            job_id,
            status=JobStatus.SKIPPED,
            error="No connected cross-module risk chain candidates found.",
        )
        session.execute(delete(OrgExposureSummary).where(OrgExposureSummary.org_id == org_id))
        session.commit()
        if queue is not None and refresh_requested:
            _queue_followup_org_risk_chains(session, queue, org_id, settings, force=False)
        return

    config = org_settings.enforce_triage_budget(
        session, org_id, job_id, settings, resolver=resolver, now=now
    )
    if config is None:
        return

    prepared = prepare_org_risk_chains(chain_input)
    if not force:
        existing_row = session.scalars(scoped(OrgExposureSummary, org_id)).one_or_none()
        stored = stored_org_exposure_summary(existing_row)
        if (
            existing_row is not None
            and stored is not None
            and existing_row.graph_digest == prepared.graph_digest
            and stored.prompt_version == ORG_RISK_CHAINS_PROMPT_VERSION
            and stored.model == config.model
        ):
            refresh_requested, refresh_force = _finish_job_and_read_refresh(
                session, org_id, job_id, status=JobStatus.COMPLETED
            )
            session.commit()
            if queue is not None and (refresh_requested or refresh_force):
                _queue_followup_org_risk_chains(
                    session, queue, org_id, settings, force=refresh_force
                )
            return

    session.rollback()  # no transaction held during outbound LLM call
    try:
        result = send_prepared_org_risk_chains(build_provider(config), prepared)
    except LLMError as exc:
        usage = record_llm_usage(
            session, org_id, config, purpose=ORG_RISK_CHAINS_PURPOSE, outcome=exc
        )
        if prepared.redactions > 0:
            usage.redaction_count = prepared.redactions
        session.commit()
        if isinstance(exc, LLMUnavailable) and retry_allowed:
            raise
        jobs.mark_job_failed(session, org_id, job_id, exc)
        log.warning(
            "org risk chains failed",
            org_id=str(org_id),
            job_id=str(job_id),
            error=jobs.describe_error(exc),
        )
        return

    validated = validate_org_risk_chains(
        chain_input, result.parsed, graph_digest=prepared.graph_digest
    )
    record = validated.to_stored(
        prompt_version=ORG_RISK_CHAINS_PROMPT_VERSION,
        config=config,
        generated_at=now or datetime.now(UTC),
    )
    _, refresh_force = _finish_job_and_read_refresh(
        session, org_id, job_id, status=JobStatus.COMPLETED
    )
    usage = record_llm_usage(
        session, org_id, config, purpose=ORG_RISK_CHAINS_PURPOSE, outcome=result
    )
    if prepared.redactions > 0:
        usage.redaction_count = prepared.redactions
    payload = record.model_dump(mode="json")
    session.execute(
        insert(OrgExposureSummary)
        .values(org_id=org_id, graph_digest=prepared.graph_digest, summary=payload)
        .on_conflict_do_update(
            index_elements=[OrgExposureSummary.org_id],
            set_={"graph_digest": prepared.graph_digest, "summary": payload},
        )
    )
    session.commit()
    if queue is not None:
        _queue_followup_org_risk_chains(session, queue, org_id, settings, force=refresh_force)

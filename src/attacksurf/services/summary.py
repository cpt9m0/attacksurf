"""AI exposure summary (ADR 0030): assemble scan context, run one LLM call, and store it.

`run_summary` is the `ai.summarize` job use case and commits; `build_summary_input` and
`store_summary` are building blocks and don't. Every query is scoped by `org_id`.
"""

from collections import Counter, defaultdict
from collections.abc import Collection, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import structlog
from pydantic import ValidationError
from sqlalchemy.orm import Session

from attacksurf.ai.binary_summary import (
    BINARY_SUMMARY_PROMPT_VERSION,
    ValidatedBinarySummary,
    prepare_binary_summary,
    send_prepared_binary_summary,
    validate_binary_summary,
)
from attacksurf.ai.factory import build_provider
from attacksurf.ai.repo_summary import (
    MAX_REPO_SUMMARY_FINDINGS,
    MAX_REPO_SUMMARY_LINKED_ASSETS,
    REPO_SUMMARY_PROMPT_VERSION,
    RepoDeployTarget,
    RepoEntrypoint,
    RepoFacts,
    RepoSummaryFinding,
    RepoSummaryFindingTriage,
    RepoSummaryInput,
    ValidatedRepoSummary,
    summarize_repo,
    validate_repo_summary,
)
from attacksurf.ai.schemas import (
    StoredBinarySummary,
    StoredRepoSummary,
    StoredSummary,
    TriagePriority,
)
from attacksurf.ai.summary import (
    MAX_SUMMARY_ASSETS,
    MAX_SUMMARY_DIFF_ASSETS,
    MAX_SUMMARY_FINDINGS,
    MAX_SUMMARY_URL_EXPOSURE_RULES,
    MAX_SUMMARY_URL_TECHNOLOGIES,
    MAX_SUMMARY_WEB_URLS,
    SUMMARY_PROMPT_VERSION,
    SUMMARY_PURPOSE,
    SummaryAsset,
    SummaryAssetChanges,
    SummaryDiff,
    SummaryFinding,
    SummaryFindingTriage,
    SummaryInput,
    SummarySeverityCounts,
    SummaryUrlContext,
    ValidatedSummary,
    summarize,
    validate_summary,
)
from attacksurf.config import Settings
from attacksurf.domain.assets import NOTABLE_TAG, AssetType, RelationKind
from attacksurf.domain.findings import ACTIVE_STATUSES, SEVERITY_RANK
from attacksurf.domain.jobs import JobNotFound, TaskQueue
from attacksurf.domain.llm import LLMConfig, LLMError, LLMUnavailable
from attacksurf.domain.net import DnsResolver
from attacksurf.domain.scans import ScanNotFound, ScanStatus
from attacksurf.infra.db.models import Asset, AssetRelation, Finding, FindingObservation, Job, Scan
from attacksurf.infra.db.tenancy import get_scoped, scoped
from attacksurf.services import (
    binary_summary,
    jobs,
    notifications,
    org_settings,
    repo_views,
    risk_chains,
    scan_views,
)
from attacksurf.services.llm_usage import record_llm_usage
from attacksurf.services.scans import root_is_active
from attacksurf.services.triage import stored_triage, triage_is_stale, url_context_digests

log = structlog.get_logger(__name__)

# Owned by AI exposure summaries (ADR 0030); re-exported from domain.assets.
_PRIORITY_ORDER = {priority: index for index, priority in enumerate(TriagePriority)}


def run_summary(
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
    """The `ai.summarize` job: one LLM call to summarize the scan's exposure (ADR 0030).

    Never touches the scan's status or its triage results. A redelivery after a summary is
    already stored returns without calling the LLM. `LLMUnavailable` raises while retries remain;
    every other `LLMError` fails only this job. Usage is committed on both success and failure.
    """
    prepared = _prepare_summary_run(session, queue, org_id=org_id, job_id=job_id)
    if prepared is None:
        return
    scan_id, root_asset_id, root_asset_type = prepared
    config = org_settings.enforce_triage_budget(
        session, org_id, job_id, settings, resolver=resolver
    )
    if config is None:
        if queue is not None:
            notifications.queue_scan_notification(session, queue, org_id, scan_id)
        return
    if root_asset_type is AssetType.REPO:
        _run_repo_summary(
            session,
            org_id=org_id,
            job_id=job_id,
            scan_id=scan_id,
            root_asset_id=root_asset_id,
            config=config,
            retry_allowed=retry_allowed,
            queue=queue,
            now=now,
        )
        return
    if root_asset_type is AssetType.BINARY:
        _run_binary_summary(
            session,
            org_id=org_id,
            job_id=job_id,
            scan_id=scan_id,
            root_asset_id=root_asset_id,
            config=config,
            retry_allowed=retry_allowed,
            queue=queue,
            now=now,
        )
        return
    summary_input = build_summary_input(session, org_id, scan_id)
    session.rollback()  # no transaction stays open during a call that can take minutes
    try:
        result = summarize(build_provider(config), summary_input)
    except LLMError as exc:
        record_llm_usage(session, org_id, config, purpose=SUMMARY_PURPOSE, outcome=exc)
        session.commit()  # tokens a failed call spent still count against the budget
        if isinstance(exc, LLMUnavailable) and retry_allowed:
            raise
        jobs.mark_job_failed(session, org_id, job_id, exc)
        log.warning(
            "exposure summary failed",
            org_id=str(org_id),
            job_id=str(job_id),
            error=jobs.describe_error(exc),
        )
        if queue is not None:
            notifications.queue_scan_notification(session, queue, org_id, scan_id)
        return
    validated = validate_summary(summary_input, result.parsed)
    # Publish under the root lock so concurrent completions cannot pass the recency check
    # against an uncommitted newer summary. Never hold this lock during the LLM call.
    # Lock before adding usage: its FK autoflush would invert start_scan's root -> org order.
    session.scalars(scoped(Asset, org_id).where(Asset.id == root_asset_id).with_for_update()).one()
    record_llm_usage(session, org_id, config, purpose=SUMMARY_PURPOSE, outcome=result)
    store_summary(
        session,
        org_id,
        scan_id,
        validated,
        config=config,
        generated_at=now or datetime.now(UTC),
    )
    latest_scan_id = session.scalar(
        scoped(Scan, org_id)
        .with_only_columns(Scan.id)
        .where(
            Scan.root_asset_id == root_asset_id,
            Scan.status == ScanStatus.COMPLETED,
            Scan.ai_summary.is_not(None),
        )
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(1)
    )
    if latest_scan_id == scan_id:
        apply_notable_tags(
            session,
            org_id,
            root_asset_id,
            [item.asset_id for item in validated.notable_assets],
        )
    session.commit()
    if queue is not None:
        notifications.queue_scan_notification(session, queue, org_id, scan_id)
        risk_chains.queue_org_risk_chains(session, queue, org_id, model=config.model)


def _run_repo_summary(
    session: Session,
    *,
    org_id: UUID,
    job_id: UUID,
    scan_id: UUID,
    root_asset_id: UUID,
    config: LLMConfig,
    retry_allowed: bool,
    queue: TaskQueue | None,
    now: datetime | None,
) -> None:
    summary_input = build_repo_summary_input(session, org_id, scan_id)
    session.rollback()  # no transaction stays open during a call that can take minutes
    try:
        result = summarize_repo(build_provider(config), summary_input)
    except LLMError as exc:
        record_llm_usage(session, org_id, config, purpose=SUMMARY_PURPOSE, outcome=exc)
        session.commit()
        if isinstance(exc, LLMUnavailable) and retry_allowed:
            raise
        jobs.mark_job_failed(session, org_id, job_id, exc)
        log.warning(
            "repository summary failed",
            org_id=str(org_id),
            job_id=str(job_id),
            error=jobs.describe_error(exc),
        )
        if queue is not None:
            notifications.queue_scan_notification(session, queue, org_id, scan_id)
        return
    validated = validate_repo_summary(summary_input, result.parsed)
    session.scalars(scoped(Asset, org_id).where(Asset.id == root_asset_id).with_for_update()).one()
    record_llm_usage(session, org_id, config, purpose=SUMMARY_PURPOSE, outcome=result)
    store_repo_summary(
        session,
        org_id,
        scan_id,
        validated,
        config=config,
        generated_at=now or datetime.now(UTC),
    )
    session.commit()
    if queue is not None:
        notifications.queue_scan_notification(session, queue, org_id, scan_id)
        risk_chains.queue_org_risk_chains(session, queue, org_id, model=config.model)


def _run_binary_summary(
    session: Session,
    *,
    org_id: UUID,
    job_id: UUID,
    scan_id: UUID,
    root_asset_id: UUID,
    config: LLMConfig,
    retry_allowed: bool,
    queue: TaskQueue | None,
    now: datetime | None,
) -> None:
    summary_input = binary_summary.build_binary_summary_input(session, org_id, scan_id)
    prepared = prepare_binary_summary(summary_input)
    session.rollback()  # no transaction stays open during a call that can take minutes
    try:
        result = send_prepared_binary_summary(build_provider(config), prepared)
    except LLMError as exc:
        usage = record_llm_usage(session, org_id, config, purpose=SUMMARY_PURPOSE, outcome=exc)
        if prepared.redactions > 0:
            usage.redaction_count = prepared.redactions
        session.commit()
        if isinstance(exc, LLMUnavailable) and retry_allowed:
            raise
        jobs.mark_job_failed(session, org_id, job_id, exc)
        log.warning(
            "binary summary failed",
            org_id=str(org_id),
            job_id=str(job_id),
            error=jobs.describe_error(exc),
        )
        if queue is not None:
            notifications.queue_scan_notification(session, queue, org_id, scan_id)
        return
    validated = validate_binary_summary(summary_input, result.parsed)
    session.scalars(scoped(Asset, org_id).where(Asset.id == root_asset_id).with_for_update()).one()
    usage = record_llm_usage(session, org_id, config, purpose=SUMMARY_PURPOSE, outcome=result)
    if prepared.redactions > 0:
        usage.redaction_count = prepared.redactions
    store_binary_summary(
        session,
        org_id,
        scan_id,
        validated,
        config=config,
        generated_at=now or datetime.now(UTC),
    )
    session.commit()
    if queue is not None:
        notifications.queue_scan_notification(session, queue, org_id, scan_id)
        risk_chains.queue_org_risk_chains(session, queue, org_id, model=config.model)


def build_summary_input(session: Session, org_id: UUID, scan_id: UUID) -> SummaryInput:
    """Assemble the bounded, tenant-scoped input for `scan_id` (no raw evidence).

    Building block: read-only, doesn't commit. Raises `ScanNotFound` for missing or foreign scans.
    """
    scan = get_scoped(session, Scan, scan_id, org_id)
    if scan is None:
        raise ScanNotFound(str(scan_id))
    root = get_scoped(session, Asset, scan.root_asset_id, org_id)
    root_domain = root.value if root is not None else ""
    changes = _to_summary_diff(scan_views.parse_diff(scan.stats))
    findings = _select_findings(session, org_id, scan_id)
    assets = _select_assets(session, org_id, scan.root_asset_id)
    return SummaryInput(
        root_domain=root_domain,
        changes=changes,
        findings=findings,
        assets=assets,
    )


def store_summary(
    session: Session,
    org_id: UUID,
    scan_id: UUID,
    validated: ValidatedSummary,
    *,
    config: LLMConfig,
    generated_at: datetime,
) -> StoredSummary:
    """Persist `validated` onto `Scan.ai_summary`. Building block: doesn't commit."""
    scan = get_scoped(session, Scan, scan_id, org_id)
    if scan is None:
        raise ScanNotFound(str(scan_id))
    record = validated.to_stored(
        prompt_version=SUMMARY_PROMPT_VERSION,
        config=config,
        generated_at=generated_at,
    )
    scan.ai_summary = record.model_dump(mode="json")
    return record


def stored_summary(scan: Scan) -> StoredSummary | None:
    """The scan's stored exposure summary, or None when absent or invalid."""
    if scan.ai_summary is None:
        return None
    try:
        return StoredSummary.model_validate(scan.ai_summary)
    except ValidationError:
        return None


def stored_repo_summary(scan: Scan) -> StoredRepoSummary | None:
    """The scan's stored repository risk summary, or None when absent or invalid."""
    if not isinstance(scan.ai_summary, Mapping) or scan.ai_summary.get("kind") != "repo":
        return None
    try:
        return StoredRepoSummary.model_validate(scan.ai_summary)
    except ValidationError:
        return None


def stored_binary_summary(scan: Scan) -> StoredBinarySummary | None:
    """The scan's stored binary/app risk summary, or None when absent or invalid."""
    if not isinstance(scan.ai_summary, Mapping) or scan.ai_summary.get("kind") != "binary":
        return None
    try:
        return StoredBinarySummary.model_validate(scan.ai_summary)
    except ValidationError:
        return None


def stored_any_summary(
    scan: Scan,
) -> StoredBinarySummary | StoredRepoSummary | StoredSummary | None:
    """Any stored summary variant for `scan`, or None."""
    return stored_binary_summary(scan) or stored_repo_summary(scan) or stored_summary(scan)


def store_binary_summary(
    session: Session,
    org_id: UUID,
    scan_id: UUID,
    validated: ValidatedBinarySummary,
    *,
    config: LLMConfig,
    generated_at: datetime,
) -> StoredBinarySummary:
    """Persist `validated` onto `Scan.ai_summary`. Building block: doesn't commit."""
    scan = get_scoped(session, Scan, scan_id, org_id)
    if scan is None:
        raise ScanNotFound(str(scan_id))
    record = validated.to_stored(
        prompt_version=BINARY_SUMMARY_PROMPT_VERSION,
        config=config,
        generated_at=generated_at,
    )
    scan.ai_summary = record.model_dump(mode="json")
    return record


def build_repo_summary_input(session: Session, org_id: UUID, scan_id: UUID) -> RepoSummaryInput:
    """Assemble bounded, tenant-scoped scanner facts and findings for a repository scan."""
    scan = get_scoped(session, Scan, scan_id, org_id)
    if scan is None:
        raise ScanNotFound(str(scan_id))
    root = get_scoped(session, Asset, scan.root_asset_id, org_id)
    if root is None:
        raise ScanNotFound(str(scan_id))
    details = root.details if isinstance(root.details, Mapping) else {}
    upload = details.get("upload")
    uploaded_name = upload.get("filename") if isinstance(upload, Mapping) else None
    repo_name = (
        uploaded_name.strip()
        if isinstance(uploaded_name, str) and uploaded_name.strip()
        else root.value
    )
    source = repo_views.repo_source(root.value).value
    stats = scan.stats if isinstance(scan.stats, Mapping) else {}
    rev = repo_views.repo_revision(stats.get("revision"))
    revision = rev.full if rev is not None else None
    changes = _to_summary_diff(scan_views.parse_diff(scan.stats))
    facts = _extract_repo_facts(session, org_id, root, details, stats)
    findings = _select_repo_findings(session, org_id, scan_id)
    return RepoSummaryInput(
        repo_name=repo_name,
        source=source,
        revision=revision,
        facts=facts,
        changes=changes,
        findings=findings,
    )


def store_repo_summary(
    session: Session,
    org_id: UUID,
    scan_id: UUID,
    validated: ValidatedRepoSummary,
    *,
    config: LLMConfig,
    generated_at: datetime,
) -> StoredRepoSummary:
    """Persist `validated` onto `Scan.ai_summary`. Building block: doesn't commit."""
    scan = get_scoped(session, Scan, scan_id, org_id)
    if scan is None:
        raise ScanNotFound(str(scan_id))
    record = validated.to_stored(
        prompt_version=REPO_SUMMARY_PROMPT_VERSION,
        config=config,
        generated_at=generated_at,
    )
    scan.ai_summary = record.model_dump(mode="json")
    return record


def apply_notable_tags(
    session: Session,
    org_id: UUID,
    root_asset_id: UUID,
    notable_asset_ids: Collection[UUID],
) -> None:
    """Sync the `notable` tag on assets under `root_asset_id` to match `notable_asset_ids`.

    Building block: doesn't commit. Adds `notable` to flagged active assets under the scan's
    root and removes it from that root's other assets. Never touches any other tag value,
    another root's assets, or another organization's assets (ADR 0030).
    """
    flagged = set(notable_asset_ids)
    # Root first (already locked by run_summary), then children by id, to avoid deadlocks with
    # concurrent manual `set_asset_tags` edits while preventing lost tag updates.
    assets = session.scalars(
        scoped(Asset, org_id)
        .where((Asset.id == root_asset_id) | (Asset.parent_id == root_asset_id))
        .order_by(Asset.parent_id.is_not(None), Asset.id)
        .with_for_update(),
        execution_options={"populate_existing": True},
    ).all()
    for asset in assets:
        current = list(asset.tags or ())
        has_tag = NOTABLE_TAG in current
        should_have = asset.id in flagged and asset.is_active
        if should_have and not has_tag:
            asset.tags = [*current, NOTABLE_TAG]
        elif not should_have and has_tag:
            asset.tags = [tag for tag in current if tag != NOTABLE_TAG]


def _prepare_summary_run(
    session: Session,
    queue: TaskQueue | None,
    *,
    org_id: UUID,
    job_id: UUID,
) -> tuple[UUID, UUID, AssetType] | None:
    job = get_scoped(session, Job, job_id, org_id)
    if job is None or job.scan_id is None:
        raise JobNotFound(str(job_id))
    scan = get_scoped(session, Scan, job.scan_id, org_id)
    if scan is None:
        raise JobNotFound(str(job_id))
    if stored_any_summary(scan) is not None:
        scan_id = scan.id
        session.rollback()
        if queue is not None:
            notifications.queue_scan_notification(session, queue, org_id, scan_id)
        return None
    if not root_is_active(session, org_id, scan):
        session.rollback()
        jobs.mark_job_skipped(session, org_id, job_id, "The domain was archived.")
        return None
    root_asset = get_scoped(session, Asset, scan.root_asset_id, org_id)
    root_type = root_asset.type if root_asset is not None else AssetType.DOMAIN
    return scan.id, scan.root_asset_id, root_type


def _extract_entrypoints(inv_map: Mapping[str, Any]) -> tuple[RepoEntrypoint, ...]:
    entrypoints: list[RepoEntrypoint] = []
    raw_eps = inv_map.get("entrypoints")
    if not isinstance(raw_eps, list):
        return ()
    for entry in raw_eps:
        if not isinstance(entry, Mapping):
            continue
        path = entry.get("path")
        if not isinstance(path, str) or not path.strip():
            continue
        cmd = entry.get("command")
        entrypoints.append(
            RepoEntrypoint(
                path=path.strip(),
                exposed_ports=_str_tuple(entry.get("exposed_ports")),
                command=cmd.strip() if isinstance(cmd, str) and cmd.strip() else None,
            )
        )
    return tuple(entrypoints)


def _extract_deploy_targets(inv_map: Mapping[str, Any]) -> tuple[RepoDeployTarget, ...]:
    deploy_targets: list[RepoDeployTarget] = []
    raw_targets = inv_map.get("ci_deploy_targets")
    if not isinstance(raw_targets, list):
        return ()
    for target in raw_targets:
        if not isinstance(target, Mapping):
            continue
        path = target.get("path")
        job = target.get("job")
        if not isinstance(path, str) or not isinstance(job, str):
            continue
        env = target.get("environment")
        deploy_targets.append(
            RepoDeployTarget(
                path=path.strip(),
                job=job.strip(),
                environment=env.strip() if isinstance(env, str) and env.strip() else None,
                actions=_str_tuple(target.get("actions")),
            )
        )
    return tuple(deploy_targets)


def _extract_repo_facts(
    session: Session,
    org_id: UUID,
    root: Asset,
    details: Mapping[str, Any],
    scan_stats: Mapping[str, Any],
) -> RepoFacts:
    raw_snapshot = (
        scan_stats.get("repo_summary_inventory") if isinstance(scan_stats, Mapping) else None
    )
    snapshot = raw_snapshot if isinstance(raw_snapshot, Mapping) else None
    source = snapshot if snapshot is not None else details

    files, total_bytes = (
        _snapshot_or_details_size(snapshot) if snapshot is not None else _repo_size_stats(details)
    )
    languages = _str_tuple(source.get("languages"))

    deps_scan = source.get("deps_scan")
    deps_map = deps_scan if isinstance(deps_scan, Mapping) else {}
    ecosystems = _str_tuple(deps_map.get("ecosystems"))
    frameworks = _str_tuple(deps_map.get("frameworks"))

    inventory = source.get("repo_inventory")
    inv_map = inventory if isinstance(inventory, Mapping) else {}
    manifests_list: list[str] = list(_str_tuple(inv_map.get("manifests")))
    for path in _str_tuple(deps_map.get("manifest_paths")):
        if path not in manifests_list:
            manifests_list.append(path)

    linked_rows = session.execute(
        scoped(Asset, org_id)
        .join(
            AssetRelation,
            (AssetRelation.to_asset_id == Asset.id) & (AssetRelation.org_id == Asset.org_id),
        )
        .where(
            AssetRelation.from_asset_id == root.id,
            AssetRelation.kind == RelationKind.REFERENCES,
            Asset.is_active.is_(True),
        )
        .with_only_columns(Asset.type, Asset.value)
        .order_by(Asset.type, Asset.value)
        .limit(MAX_REPO_SUMMARY_LINKED_ASSETS)
    ).all()
    linked_assets = tuple(
        f"{asset_value} ({asset_type.value})" for asset_type, asset_value in linked_rows
    )

    if snapshot is not None:
        external_refs = _str_tuple(snapshot.get("external_references"))
        history_scanned = snapshot.get("history_scanned") is True
    else:
        static_refs = details.get("static_references")
        static_map = static_refs if isinstance(static_refs, Mapping) else {}
        external_refs = _str_tuple(static_map.get("info_only"))
        secrets_scan = details.get("secrets_scan")
        history_scanned = (
            isinstance(secrets_scan, Mapping) and secrets_scan.get("history_scanned") is True
        )

    return RepoFacts(
        files=files,
        total_bytes=total_bytes,
        languages=languages,
        ecosystems=ecosystems,
        frameworks=frameworks,
        manifests=tuple(manifests_list),
        entrypoints=_extract_entrypoints(inv_map),
        ci_deploy_targets=_extract_deploy_targets(inv_map),
        linked_assets=linked_assets,
        external_references=external_refs,
        history_scanned=history_scanned,
    )


def _snapshot_or_details_size(snapshot: Mapping[str, Any]) -> tuple[int | None, int | None]:
    files = snapshot.get("files")
    if isinstance(files, int) and not isinstance(files, bool):
        total_bytes = snapshot.get("total_bytes")
        valid_bytes = (
            total_bytes
            if isinstance(total_bytes, int) and not isinstance(total_bytes, bool)
            else None
        )
        return files, valid_bytes
    return None, None


def _repo_size_stats(details: Mapping[str, Any]) -> tuple[int | None, int | None]:
    candidates: list[Mapping[str, Any]] = []
    for key in ("secrets_scan", "config_scan", "sast_scan"):
        raw = details.get(key)
        if isinstance(raw, Mapping):
            candidates.append(raw)
    deps_scan = details.get("deps_scan")
    if isinstance(deps_scan, Mapping):
        extraction = deps_scan.get("extraction")
        if isinstance(extraction, Mapping):
            candidates.append(extraction)
    for item in candidates:
        files = item.get("files")
        total_bytes = item.get("total_bytes")
        if isinstance(files, int) and not isinstance(files, bool):
            valid_bytes = (
                total_bytes
                if isinstance(total_bytes, int) and not isinstance(total_bytes, bool)
                else None
            )
            return files, valid_bytes
    return None, None


def _str_tuple(raw: object) -> tuple[str, ...]:
    if not isinstance(raw, list):
        return ()
    out: list[str] = []
    for item in raw:
        if isinstance(item, str) and item.strip() and item.strip() not in out:
            out.append(item.strip())
    return tuple(out)


def _select_repo_findings(
    session: Session, org_id: UUID, scan_id: UUID
) -> tuple[RepoSummaryFinding, ...]:
    rows = session.scalars(
        scoped(Finding, org_id)
        .join(
            FindingObservation,
            (FindingObservation.finding_id == Finding.id)
            & (FindingObservation.org_id == Finding.org_id),
        )
        .where(
            FindingObservation.scan_id == scan_id,
            FindingObservation.suppressed.is_(False),
            Finding.status.in_(ACTIVE_STATUSES),
            Finding.suppressed.is_(False),
        )
    ).all()

    candidates: list[tuple[Finding, str, RepoSummaryFindingTriage | None]] = []
    for finding in rows:
        triage = stored_triage(finding)
        current_triage: RepoSummaryFindingTriage | None = None
        if triage is not None and not triage_is_stale(finding, triage):
            current_triage = RepoSummaryFindingTriage(
                priority=triage.priority,
                adjusted_severity=triage.adjusted_severity,
                false_positive_likelihood=triage.false_positive_likelihood,
                rationale=triage.rationale,
                likely_test_or_example=triage.likely_test_or_example,
                dev_dependency_only=triage.dev_dependency_only,
            )
        candidates.append((finding, finding.location or "", current_triage))

    candidates.sort(key=_repo_finding_sort_key)
    selected = candidates[:MAX_REPO_SUMMARY_FINDINGS]
    return tuple(
        RepoSummaryFinding(
            ref=f"F{index}",
            finding_id=finding.id,
            rule_id=finding.rule_id,
            category=repo_views.finding_category(finding.rule_id).value,
            title=finding.title,
            severity=finding.severity,
            location=location,
            triage=current_triage,
        )
        for index, (finding, location, current_triage) in enumerate(selected, start=1)
    )


def _repo_finding_sort_key(
    item: tuple[Finding, str, RepoSummaryFindingTriage | None],
) -> tuple[int, int, int, int, str, UUID]:
    finding, _, triage = item
    if triage is not None:
        return (
            0,
            _PRIORITY_ORDER[triage.priority],
            -SEVERITY_RANK[triage.adjusted_severity],
            -SEVERITY_RANK[finding.severity],
            finding.title,
            finding.id,
        )
    return (
        1,
        len(_PRIORITY_ORDER),
        -SEVERITY_RANK[finding.severity],
        -SEVERITY_RANK[finding.severity],
        finding.title,
        finding.id,
    )


def _select_findings(session: Session, org_id: UUID, scan_id: UUID) -> tuple[SummaryFinding, ...]:
    rows = session.execute(
        scoped(Finding, org_id)
        .add_columns(Asset.value)
        .join(
            FindingObservation,
            (FindingObservation.finding_id == Finding.id)
            & (FindingObservation.org_id == Finding.org_id),
        )
        .join(Asset, (Asset.id == Finding.asset_id) & (Asset.org_id == Finding.org_id))
        .where(
            FindingObservation.scan_id == scan_id,
            Finding.status.in_(ACTIVE_STATUSES),
            ~Asset.type.in_((AssetType.BINARY, AssetType.REPO)),
        )
    ).all()

    digests = url_context_digests(session, org_id, [finding.asset_id for finding, _ in rows])
    candidates: list[tuple[Finding, str, SummaryFindingTriage | None]] = []
    for finding, asset_value in rows:
        triage = stored_triage(finding)
        current_triage: SummaryFindingTriage | None = None
        if triage is not None and not triage_is_stale(
            finding, triage, context_digest=digests.get(finding.asset_id)
        ):
            current_triage = SummaryFindingTriage(
                priority=triage.priority,
                adjusted_severity=triage.adjusted_severity,
                false_positive_likelihood=triage.false_positive_likelihood,
                rationale=triage.rationale,
            )
        candidates.append((finding, asset_value, current_triage))

    candidates.sort(key=_finding_sort_key)
    selected = candidates[:MAX_SUMMARY_FINDINGS]
    return tuple(
        SummaryFinding(
            ref=f"F{index}",
            finding_id=finding.id,
            rule_id=finding.rule_id,
            title=finding.title,
            severity=finding.severity,
            asset_name=asset_value,
            triage=current_triage,
        )
        for index, (finding, asset_value, current_triage) in enumerate(selected, start=1)
    )


def _finding_sort_key(
    item: tuple[Finding, str, SummaryFindingTriage | None],
) -> tuple[int, int, int, int, str, UUID]:
    finding, _, triage = item
    if triage is not None:
        return (
            0,
            _PRIORITY_ORDER[triage.priority],
            -SEVERITY_RANK[triage.adjusted_severity],
            -SEVERITY_RANK[finding.severity],
            finding.title,
            finding.id,
        )
    return (
        1,
        len(_PRIORITY_ORDER),
        -SEVERITY_RANK[finding.severity],
        -SEVERITY_RANK[finding.severity],
        finding.title,
        finding.id,
    )


def _select_assets(session: Session, org_id: UUID, root_asset_id: UUID) -> tuple[SummaryAsset, ...]:
    all_rows = session.scalars(
        scoped(Asset, org_id)
        .where(
            Asset.is_active.is_(True),
            (Asset.id == root_asset_id) | (Asset.parent_id == root_asset_id),
        )
        .order_by(Asset.value, Asset.type, Asset.id)
    ).all()
    url_rows = [asset for asset in all_rows if asset.type is AssetType.URL]
    if not url_rows:
        return tuple(
            SummaryAsset(
                ref=f"A{index}",
                asset_id=asset.id,
                name=asset.value,
                asset_type=asset.type,
            )
            for index, asset in enumerate(all_rows[:MAX_SUMMARY_ASSETS], start=1)
        )

    active_url_findings = session.scalars(
        scoped(Finding, org_id).where(
            Finding.asset_id.in_([asset.id for asset in url_rows]),
            Finding.status.in_(ACTIVE_STATUSES),
        )
    ).all()
    by_url: defaultdict[UUID, list[Finding]] = defaultdict(list)
    for finding in active_url_findings:
        by_url[finding.asset_id].append(finding)

    ranked_urls = sorted(
        url_rows,
        key=lambda asset: (
            -len(by_url[asset.id]),
            -max((SEVERITY_RANK[f.severity] for f in by_url[asset.id]), default=-1),
            asset.value,
            asset.id,
        ),
    )
    reserved_urls = ranked_urls[:MAX_SUMMARY_WEB_URLS]
    enriched_ids = {asset.id for asset in reserved_urls}
    if len(all_rows) <= MAX_SUMMARY_ASSETS:
        selected = all_rows
    else:
        others = [asset for asset in all_rows if asset.id not in enriched_ids]
        selected = sorted(
            [*reserved_urls, *others[: MAX_SUMMARY_ASSETS - len(reserved_urls)]],
            key=lambda asset: (asset.value, asset.type, asset.id),
        )

    return tuple(
        SummaryAsset(
            ref=f"A{index}",
            asset_id=asset.id,
            name=asset.value,
            asset_type=asset.type,
            web=_url_context(asset, by_url[asset.id]) if asset.id in enriched_ids else None,
        )
        for index, asset in enumerate(selected, start=1)
    )


def _url_context(asset: Asset, findings: Sequence[Finding]) -> SummaryUrlContext:
    details = asset.details if isinstance(asset.details, Mapping) else {}
    raw_web = details.get("web")
    web = raw_web if isinstance(raw_web, Mapping) else {}

    raw_status = web.get("status_code")
    status_code = (
        raw_status if isinstance(raw_status, int) and not isinstance(raw_status, bool) else None
    )
    raw_title = web.get("title")
    title = raw_title if isinstance(raw_title, str) else ""

    techs: list[str] = []
    raw_techs = details.get("technologies")
    if isinstance(raw_techs, list):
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
            techs.append(label)
            if len(techs) >= MAX_SUMMARY_URL_TECHNOLOGIES:
                break

    sev_counts = Counter(finding.severity for finding in findings)
    ordered_counts = tuple(
        (severity.value, sev_counts[severity])
        for severity in sorted(sev_counts, key=lambda s: -SEVERITY_RANK[s])
    )
    seen_rules: list[str] = []
    for finding in sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id)):
        if finding.rule_id not in seen_rules:
            seen_rules.append(finding.rule_id)
            if len(seen_rules) >= MAX_SUMMARY_URL_EXPOSURE_RULES:
                break

    return SummaryUrlContext(
        status_code=status_code,
        title=title,
        technologies=tuple(techs),
        exposure_counts=ordered_counts,
        exposure_rules=tuple(seen_rules),
    )


def _to_summary_diff(diff: scan_views.DiffSummary | None) -> SummaryDiff | None:
    if diff is None:
        return None
    return SummaryDiff(
        new_findings=_to_severity_counts(diff.new_findings),
        fixed_findings=_to_severity_counts(diff.fixed_findings),
        regressed_findings=_to_severity_counts(diff.regressed_findings),
        total_findings=_to_severity_counts(diff.total_findings),
        new_assets=_to_asset_changes(diff.new_assets),
        disappeared_assets=_to_asset_changes(diff.disappeared_assets),
    )


def _to_severity_counts(bucket: scan_views.SeverityBucket) -> SummarySeverityCounts:
    return SummarySeverityCounts(
        total=bucket.total,
        by_severity=tuple((sev, count) for sev, count in bucket.by_severity if count > 0),
    )


def _to_asset_changes(bucket: scan_views.DiffAssetBucket) -> SummaryAssetChanges:
    return SummaryAssetChanges(
        total=bucket.total,
        names=tuple(asset.value for asset in bucket.assets[:MAX_SUMMARY_DIFF_ASSETS]),
    )

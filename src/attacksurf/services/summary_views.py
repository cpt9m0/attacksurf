"""What the UI shows about a scan's AI exposure summary (ADR 0030). Read-only and tenant-scoped."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from uuid import UUID

from sqlalchemy import func
from sqlalchemy.orm import Session

from attacksurf.ai.risk_chains import prepare_org_risk_chains
from attacksurf.ai.schemas import (
    MIN_CHAIN_ASSETS,
    MIN_CHAIN_FINDINGS,
    StoredBinarySummary,
    StoredCrossModuleRiskChain,
    StoredKeyRisk,
    StoredOrgExposureSummary,
    StoredRepoSummary,
    StoredSecretRotation,
    StoredSummary,
    TriagePriority,
)
from attacksurf.domain.assets import AssetType
from attacksurf.domain.findings import ACTIVE_STATUSES, Severity
from attacksurf.domain.risk_chains import finding_module, ordered_modules
from attacksurf.domain.scans import JobStatus, ScanNotFound, ScanStatus
from attacksurf.infra.db.models import Asset, Finding, Job, OrgExposureSummary, Scan
from attacksurf.infra.db.tenancy import get_scoped, scoped
from attacksurf.services.risk_chains import (
    ORG_RISK_CHAINS_STAGE,
    asset_display_name,
    build_org_risk_chains_input,
    stored_org_exposure_summary,
)
from attacksurf.services.summary import (
    stored_binary_summary,
    stored_repo_summary,
    stored_summary,
)
from attacksurf.services.triage import (
    BATCH_STAGE,
    COORDINATOR_STAGE,
    DONE_STAGE,
    SUMMARY_STAGE,
    TRIAGE_STAGES,
)

SUMMARY_START_GRACE = timedelta(minutes=1)
MAX_DASHBOARD_SUMMARIES = 8
MAX_DASHBOARD_RISKS = 3
_UNFINISHED = (JobStatus.QUEUED, JobStatus.RUNNING)
_ACTIVE_SCAN = (ScanStatus.QUEUED, ScanStatus.RUNNING)


class SummaryState(StrEnum):
    # Scan is still running, or just completed and its AI jobs haven't appeared yet.
    AWAITING_SCAN = "awaiting_scan"
    # Scan ended without a summary (failed, cancelled, or predates summaries).
    NOT_STARTED = "not_started"
    # Triage is running, or `ai.summarize` is queued.
    PENDING = "pending"
    # `ai.summarize` is currently running.
    RUNNING = "running"
    SKIPPED = "skipped"
    FAILED = "failed"
    DONE = "done"


@dataclass(frozen=True)
class SummaryRiskView:
    finding_id: UUID
    title: str
    severity: Severity
    asset_value: str
    why: str


@dataclass(frozen=True)
class SummaryNotableAssetView:
    asset_id: UUID
    value: str
    asset_type: AssetType
    reason: str


@dataclass(frozen=True)
class SummaryChainFindingView:
    finding_id: UUID
    title: str
    severity: Severity


@dataclass(frozen=True)
class SummaryRiskChainView:
    title: str
    findings: tuple[SummaryChainFindingView, ...]
    asset_id: UUID | None
    asset_value: str | None
    why: str


@dataclass(frozen=True)
class RepoSummarySecretView:
    finding_id: UUID
    title: str
    severity: Severity
    location: str
    target: str
    urgency: str


@dataclass(frozen=True)
class ScanSummaryView:
    state: SummaryState
    notice: str | None
    summary: StoredSummary | None
    key_risks: tuple[SummaryRiskView, ...]
    notable_assets: tuple[SummaryNotableAssetView, ...]
    risk_chains: tuple[SummaryRiskChainView, ...] = ()
    repo_summary: StoredRepoSummary | None = None
    secrets_to_rotate: tuple[RepoSummarySecretView, ...] = ()
    is_repo: bool = False
    binary_summary: StoredBinarySummary | None = None
    is_binary: bool = False

    @property
    def active(self) -> bool:
        """Whether the page should keep polling."""
        return self.state in (
            SummaryState.AWAITING_SCAN,
            SummaryState.PENDING,
            SummaryState.RUNNING,
        )


@dataclass(frozen=True)
class RootSummaryCard:
    root_id: UUID
    root_value: str
    scan_id: UUID
    summary: StoredSummary
    top_risks: tuple[SummaryRiskView, ...]
    notable_count: int


@dataclass(frozen=True)
class OrgChainAssetView:
    asset_id: UUID
    asset_type: AssetType
    display_name: str
    value: str


@dataclass(frozen=True)
class OrgChainFindingView:
    finding_id: UUID
    title: str
    severity: Severity
    module: str
    asset_id: UUID
    asset_name: str


@dataclass(frozen=True)
class OrgRiskChainView:
    title: str
    severity: Severity
    priority: TriagePriority
    modules: tuple[str, ...]
    assets: tuple[OrgChainAssetView, ...]
    findings: tuple[OrgChainFindingView, ...]
    why: str
    remediation: str


@dataclass(frozen=True)
class OrgExposureSummaryView:
    state: SummaryState
    notice: str | None
    summary: StoredOrgExposureSummary | None
    risk_chains: tuple[OrgRiskChainView, ...]
    candidate_count: int
    is_stale: bool

    @property
    def active(self) -> bool:
        """Whether the dashboard card should keep polling."""
        return self.state in (SummaryState.PENDING, SummaryState.RUNNING)

    @property
    def visible(self) -> bool:
        """Whether the dashboard card has anything to show (hides empty DNS-only orgs)."""
        return (
            self.summary is not None
            or self.state in (SummaryState.PENDING, SummaryState.RUNNING)
            or self.state in (SummaryState.SKIPPED, SummaryState.FAILED)
            or self.candidate_count > 0
        )


def get_scan_summary(
    session: Session, org_id: UUID, scan_id: UUID, *, now: datetime | None = None
) -> ScanSummaryView:
    """The scan's exposure or repository risk summary card state. Raises `ScanNotFound`."""
    scan = get_scoped(session, Scan, scan_id, org_id)
    if scan is None:
        raise ScanNotFound(str(scan_id))
    binary_stored = stored_binary_summary(scan)
    if binary_stored is not None:
        risks = _resolve_risks_from(session, org_id, binary_stored.top_risks)
        return ScanSummaryView(
            state=SummaryState.DONE,
            notice=None,
            summary=None,
            binary_summary=binary_stored,
            key_risks=risks,
            notable_assets=(),
            is_binary=True,
        )
    repo_stored = stored_repo_summary(scan)
    if repo_stored is not None:
        risks = _resolve_risks_from(session, org_id, repo_stored.top_risks)
        secrets = _resolve_secrets_to_rotate(session, org_id, repo_stored.secrets_to_rotate)
        return ScanSummaryView(
            state=SummaryState.DONE,
            notice=None,
            summary=None,
            repo_summary=repo_stored,
            key_risks=risks,
            secrets_to_rotate=secrets,
            notable_assets=(),
            is_repo=True,
        )
    stored = stored_summary(scan)
    if stored is not None:
        risks = _resolve_risks_from(session, org_id, stored.key_risks)
        assets = _resolve_assets(session, org_id, stored)
        chains = _resolve_risk_chains(session, org_id, stored)
        return ScanSummaryView(
            state=SummaryState.DONE,
            notice=None,
            summary=stored,
            key_risks=risks,
            notable_assets=assets,
            risk_chains=chains,
        )
    root_type = session.scalar(
        scoped(Asset, org_id).with_only_columns(Asset.type).where(Asset.id == scan.root_asset_id)
    )
    is_repo = root_type is AssetType.REPO
    is_binary = root_type is AssetType.BINARY
    run = session.scalars(
        scoped(Job, org_id)
        .where(Job.scan_id == scan_id, Job.stage.in_(TRIAGE_STAGES))
        .order_by(Job.created_at, Job.id)
    ).all()
    state, notice = _summary_state(run, scan, now or datetime.now(UTC))
    return ScanSummaryView(
        state=state,
        notice=notice,
        summary=None,
        key_risks=(),
        notable_assets=(),
        is_repo=is_repo,
        is_binary=is_binary,
    )


def get_latest_binary_summary(
    session: Session, org_id: UUID, binary_id: UUID
) -> tuple[UUID | None, ScanSummaryView | None]:
    """The newest scan's ID and `ScanSummaryView` for one binary, or `(None, None)`."""
    latest_scan_id = session.scalar(
        scoped(Scan, org_id)
        .with_only_columns(Scan.id)
        .where(Scan.root_asset_id == binary_id)
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(1)
    )
    if latest_scan_id is None:
        return None, None
    return latest_scan_id, get_scan_summary(session, org_id, latest_scan_id)


def get_latest_repo_summary(
    session: Session, org_id: UUID, repo_id: UUID
) -> tuple[UUID | None, ScanSummaryView | None]:
    """The newest scan's ID and `ScanSummaryView` for one repository, or `(None, None)`."""
    latest_scan_id = session.scalar(
        scoped(Scan, org_id)
        .with_only_columns(Scan.id)
        .where(Scan.root_asset_id == repo_id)
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(1)
    )
    if latest_scan_id is None:
        return None, None
    return latest_scan_id, get_scan_summary(session, org_id, latest_scan_id)


def list_latest_root_summaries(session: Session, org_id: UUID) -> tuple[RootSummaryCard, ...]:
    """Latest AI exposure summary per active root domain for the dashboard (top 3 risks each)."""
    latest = (
        scoped(Scan, org_id)
        .where(Scan.status == ScanStatus.COMPLETED, Scan.ai_summary.is_not(None))
        .with_only_columns(
            Scan.root_asset_id,
            Scan.id.label("scan_id"),
            Scan.created_at.label("scan_at"),
            func.row_number()
            .over(
                partition_by=Scan.root_asset_id,
                order_by=(Scan.created_at.desc(), Scan.id.desc()),
            )
            .label("rank"),
        )
        .subquery()
    )
    rows = session.execute(
        scoped(Asset, org_id)
        .add_columns(Scan)
        .join(latest, (latest.c.root_asset_id == Asset.id) & (latest.c.rank == 1))
        .join(Scan, (Scan.id == latest.c.scan_id) & (Scan.org_id == org_id))
        .where(
            Asset.type == AssetType.DOMAIN,
            Asset.parent_id.is_(None),
            Asset.is_active.is_(True),
        )
        .order_by(latest.c.scan_at.desc(), Asset.value)
        .limit(MAX_DASHBOARD_SUMMARIES)
    ).all()

    parsed: list[tuple[Asset, Scan, StoredSummary]] = []
    all_finding_ids: set[UUID] = set()
    for root, scan in rows:
        stored = stored_summary(scan)
        if stored is None:
            continue
        parsed.append((root, scan, stored))
        for risk in stored.key_risks[:MAX_DASHBOARD_RISKS]:
            all_finding_ids.add(risk.finding_id)

    findings_by_id = _load_findings(session, org_id, all_finding_ids)
    cards: list[RootSummaryCard] = []
    for root, scan, stored in parsed:
        top_risks = tuple(
            SummaryRiskView(
                finding_id=risk.finding_id,
                title=title,
                severity=severity,
                asset_value=asset_value,
                why=risk.why,
            )
            for risk in stored.key_risks[:MAX_DASHBOARD_RISKS]
            if (resolved := findings_by_id.get(risk.finding_id)) is not None
            for title, severity, asset_value in (resolved,)
        )
        cards.append(
            RootSummaryCard(
                root_id=root.id,
                root_value=root.value,
                scan_id=scan.id,
                summary=stored,
                top_risks=top_risks,
                notable_count=len(stored.notable_assets),
            )
        )
    return tuple(cards)


def get_org_exposure_summary(session: Session, org_id: UUID) -> OrgExposureSummaryView:
    """The org-level AI exposure summary and validated cross-module risk chains (#111)."""
    latest_job = session.scalars(
        scoped(Job, org_id)
        .where(Job.scan_id.is_(None), Job.stage == ORG_RISK_CHAINS_STAGE)
        .order_by(Job.created_at.desc(), Job.id.desc())
        .limit(1)
    ).first()
    row = session.scalars(scoped(OrgExposureSummary, org_id)).one_or_none()
    stored = stored_org_exposure_summary(row)

    chain_input = build_org_risk_chains_input(session, org_id)
    candidate_count = len(chain_input.candidates)
    current_digest = (
        prepare_org_risk_chains(chain_input).graph_digest if chain_input.candidates else None
    )
    resolved_chains = _resolve_org_risk_chains(session, org_id, stored) if stored else ()
    filtered_summary = (
        stored.model_copy(
            update={
                "risk_chains": [
                    StoredCrossModuleRiskChain(
                        title=chain.title,
                        severity=chain.severity,
                        priority=chain.priority,
                        finding_ids=[item.finding_id for item in chain.findings],
                        asset_ids=[asset.asset_id for asset in chain.assets],
                        modules=list(chain.modules),
                        why=chain.why,
                        remediation=chain.remediation,
                    )
                    for chain in resolved_chains
                ]
            }
        )
        if stored is not None
        else None
    )

    state, notice = _org_summary_state(latest_job, filtered_summary)
    is_stale = filtered_summary is not None and current_digest != filtered_summary.graph_digest
    return OrgExposureSummaryView(
        state=state,
        notice=notice,
        summary=filtered_summary,
        risk_chains=resolved_chains,
        candidate_count=candidate_count,
        is_stale=is_stale,
    )


def _org_summary_state(
    latest_job: Job | None, stored: StoredOrgExposureSummary | None
) -> tuple[SummaryState, str | None]:
    active_states = {
        JobStatus.QUEUED: SummaryState.PENDING,
        JobStatus.RUNNING: SummaryState.RUNNING,
    }
    if latest_job is not None and latest_job.status in active_states:
        return active_states[latest_job.status], None
    if stored is not None:
        notice = None
        if (
            latest_job is not None
            and latest_job.finished_at is not None
            and latest_job.finished_at > stored.generated_at
        ):
            if latest_job.status is JobStatus.FAILED:
                notice = "Latest risk-chain refresh failed."
            elif latest_job.status is JobStatus.SKIPPED:
                notice = latest_job.error
        return SummaryState.DONE, notice
    terminal_states = {
        JobStatus.SKIPPED: (SummaryState.SKIPPED, latest_job.error if latest_job else None),
        JobStatus.FAILED: (SummaryState.FAILED, "AI risk-chain analysis could not run."),
    }
    if latest_job is not None and latest_job.status in terminal_states:
        return terminal_states[latest_job.status]
    return SummaryState.NOT_STARTED, None


def _resolve_org_risk_chains(
    session: Session, org_id: UUID, stored: StoredOrgExposureSummary
) -> tuple[OrgRiskChainView, ...]:
    if not stored.risk_chains:
        return ()
    finding_ids = {fid for chain in stored.risk_chains for fid in chain.finding_ids}
    asset_ids = {aid for chain in stored.risk_chains for aid in chain.asset_ids}
    findings_rows = session.execute(
        scoped(Finding, org_id)
        .add_columns(Asset)
        .join(Asset, (Asset.id == Finding.asset_id) & (Asset.org_id == org_id))
        .where(
            Finding.id.in_(finding_ids),
            Finding.status.in_(ACTIVE_STATUSES),
            Finding.suppressed.is_(False),
            Asset.is_active.is_(True),
        )
    ).all()
    findings_by_id: dict[UUID, tuple[Finding, Asset]] = {
        finding.id: (finding, asset) for finding, asset in findings_rows
    }
    assets_by_id: dict[UUID, Asset] = (
        {
            asset.id: asset
            for asset in session.scalars(
                scoped(Asset, org_id).where(Asset.id.in_(asset_ids), Asset.is_active.is_(True))
            )
        }
        if asset_ids
        else {}
    )

    resolved: list[OrgRiskChainView] = []
    for chain in stored.risk_chains:
        chain_findings: list[OrgChainFindingView] = []
        chain_modules = []
        finding_asset_ids: set[UUID] = set()
        for fid in chain.finding_ids:
            loaded = findings_by_id.get(fid)
            if loaded is None:
                continue
            finding, asset = loaded
            mod = finding_module(finding.rule_id, asset.type)
            chain_modules.append(mod)
            finding_asset_ids.add(asset.id)
            chain_findings.append(
                OrgChainFindingView(
                    finding_id=finding.id,
                    title=finding.title,
                    severity=finding.severity,
                    module=mod.value,
                    asset_id=asset.id,
                    asset_name=asset_display_name(asset),
                )
            )
        if len(chain_findings) < MIN_CHAIN_FINDINGS or len(finding_asset_ids) < MIN_CHAIN_ASSETS:
            continue
        chain_assets = tuple(
            OrgChainAssetView(
                asset_id=asset.id,
                asset_type=asset.type,
                display_name=asset_display_name(asset),
                value=asset.value,
            )
            for aid in chain.asset_ids
            if (asset := assets_by_id.get(aid)) is not None
        )
        if len(chain_assets) < MIN_CHAIN_ASSETS:
            continue
        resolved.append(
            OrgRiskChainView(
                title=chain.title,
                severity=chain.severity,
                priority=chain.priority,
                modules=tuple(mod.value for mod in ordered_modules(chain_modules)),
                assets=chain_assets,
                findings=tuple(chain_findings),
                why=chain.why,
                remediation=chain.remediation,
            )
        )
    return tuple(resolved)


def _summary_state(
    run: Sequence[Job], scan: Scan, now: datetime
) -> tuple[SummaryState, str | None]:
    summary_jobs = [job for job in run if job.stage == SUMMARY_STAGE]
    if summary_jobs:
        return _summary_job_outcome(summary_jobs[-1])
    return _pre_summary_state(run, scan, now)


def _summary_job_outcome(latest: Job) -> tuple[SummaryState, str | None]:
    outcomes = {
        JobStatus.QUEUED: (SummaryState.PENDING, None),
        JobStatus.RUNNING: (SummaryState.RUNNING, None),
        JobStatus.SKIPPED: (SummaryState.SKIPPED, latest.error),
        JobStatus.FAILED: (SummaryState.FAILED, "AI exposure summary could not run."),
    }
    return outcomes.get(latest.status, (SummaryState.NOT_STARTED, None))


def _pre_summary_state(
    run: Sequence[Job], scan: Scan, now: datetime
) -> tuple[SummaryState, str | None]:
    coordinator = _coordinator(run)
    if coordinator is None:
        state = (
            SummaryState.AWAITING_SCAN
            if _scan_may_still_start(scan, now)
            else SummaryState.NOT_STARTED
        )
        return state, None
    if coordinator.status in _UNFINISHED:
        return SummaryState.PENDING, None
    if coordinator.status is JobStatus.SKIPPED:
        return SummaryState.SKIPPED, coordinator.error
    if coordinator.status is not JobStatus.COMPLETED:
        return SummaryState.FAILED, "AI exposure summary could not run."
    return _post_coordinator_state(run, coordinator, now)


def _post_coordinator_state(
    run: Sequence[Job], coordinator: Job, now: datetime
) -> tuple[SummaryState, str | None]:
    batches = [job for job in run if job.stage == BATCH_STAGE]
    done_jobs = [job for job in run if job.stage == DONE_STAGE]
    if any(job.status in _UNFINISHED for job in (*batches, *done_jobs)):
        return SummaryState.PENDING, None
    if any(job.status is JobStatus.FAILED for job in done_jobs):
        return SummaryState.FAILED, "AI exposure summary could not run."
    # Triage just finished (either via `triage_done` or nothing-new `triage`): allow a short
    # grace window for `_queue_summary` to commit the `summary` job row.
    finisher = done_jobs[-1] if done_jobs else coordinator
    if finisher.finished_at is not None and now - finisher.finished_at <= SUMMARY_START_GRACE:
        return SummaryState.PENDING, None
    return SummaryState.NOT_STARTED, None


def _scan_may_still_start(scan: Scan, now: datetime) -> bool:
    if scan.status in _ACTIVE_SCAN:
        return True
    return (
        scan.status is ScanStatus.COMPLETED
        and scan.finished_at is not None
        and now - scan.finished_at <= SUMMARY_START_GRACE
    )


def _coordinator(run: Sequence[Job]) -> Job | None:
    coordinators = [job for job in run if job.stage == COORDINATOR_STAGE]
    unfinished = [job for job in coordinators if job.status in _UNFINISHED]
    if unfinished:
        return unfinished[-1]
    return coordinators[-1] if coordinators else None


def _resolve_risks_from(
    session: Session, org_id: UUID, key_risks: Sequence[StoredKeyRisk]
) -> tuple[SummaryRiskView, ...]:
    ids = {risk.finding_id for risk in key_risks}
    findings = _load_findings(session, org_id, ids)
    return tuple(
        SummaryRiskView(
            finding_id=risk.finding_id,
            title=title,
            severity=severity,
            asset_value=asset_value,
            why=risk.why,
        )
        for risk in key_risks
        if (resolved := findings.get(risk.finding_id)) is not None
        for title, severity, asset_value in (resolved,)
    )


def _resolve_secrets_to_rotate(
    session: Session, org_id: UUID, items: Sequence[StoredSecretRotation]
) -> tuple[RepoSummarySecretView, ...]:
    ids = {item.finding_id for item in items}
    if not ids:
        return ()
    rows = session.scalars(scoped(Finding, org_id).where(Finding.id.in_(ids))).all()
    by_id = {finding.id: finding for finding in rows}
    return tuple(
        RepoSummarySecretView(
            finding_id=item.finding_id,
            title=finding.title,
            severity=finding.severity,
            location=finding.location or "",
            target=item.target,
            urgency=item.urgency,
        )
        for item in items
        if (finding := by_id.get(item.finding_id)) is not None
    )


def _load_findings(
    session: Session, org_id: UUID, finding_ids: set[UUID]
) -> dict[UUID, tuple[str, Severity, str]]:
    if not finding_ids:
        return {}
    rows = session.execute(
        scoped(Finding, org_id)
        .add_columns(Asset.value)
        .join(Asset, (Asset.id == Finding.asset_id) & (Asset.org_id == Finding.org_id))
        .where(Finding.id.in_(finding_ids))
    ).all()
    return {
        finding.id: (finding.title, finding.severity, asset_value) for finding, asset_value in rows
    }


def _resolve_assets(
    session: Session, org_id: UUID, stored: StoredSummary
) -> tuple[SummaryNotableAssetView, ...]:
    ids = {item.asset_id for item in stored.notable_assets}
    if not ids:
        return ()
    rows = session.scalars(scoped(Asset, org_id).where(Asset.id.in_(ids))).all()
    by_id = {asset.id: asset for asset in rows}
    return tuple(
        SummaryNotableAssetView(
            asset_id=item.asset_id,
            value=asset.value,
            asset_type=asset.type,
            reason=item.reason,
        )
        for item in stored.notable_assets
        if (asset := by_id.get(item.asset_id)) is not None
    )


def _resolve_risk_chains(
    session: Session, org_id: UUID, stored: StoredSummary
) -> tuple[SummaryRiskChainView, ...]:
    if not stored.risk_chains:
        return ()
    finding_ids = {fid for chain in stored.risk_chains for fid in chain.finding_ids}
    findings = _load_findings(session, org_id, finding_ids)
    asset_ids = {chain.asset_id for chain in stored.risk_chains if chain.asset_id is not None}
    assets_by_id = (
        {
            asset.id: asset
            for asset in session.scalars(scoped(Asset, org_id).where(Asset.id.in_(asset_ids)))
        }
        if asset_ids
        else {}
    )
    resolved_chains: list[SummaryRiskChainView] = []
    for chain in stored.risk_chains:
        chain_findings = tuple(
            SummaryChainFindingView(finding_id=fid, title=title, severity=severity)
            for fid in chain.finding_ids
            if (loaded := findings.get(fid)) is not None
            for title, severity, _ in (loaded,)
        )
        if len(chain_findings) < MIN_CHAIN_FINDINGS:
            continue
        asset = assets_by_id.get(chain.asset_id) if chain.asset_id is not None else None
        resolved_chains.append(
            SummaryRiskChainView(
                title=chain.title,
                findings=chain_findings,
                asset_id=asset.id if asset is not None else None,
                asset_value=asset.value if asset is not None else None,
                why=chain.why,
            )
        )
    return tuple(resolved_chains)

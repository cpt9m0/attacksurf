"""Integration tests for cross-module risk-chains orchestration (#111)."""

import threading
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import pytest
from pydantic import BaseModel, SecretStr
from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session, sessionmaker

from attacksurf.ai.risk_chains import ORG_RISK_CHAINS_PROMPT_VERSION, ORG_RISK_CHAINS_PURPOSE
from attacksurf.ai.schemas import CrossModuleRiskChain, OrgExposureSummary, TriagePriority
from attacksurf.config import Settings
from attacksurf.domain.assets import AssetSource, AssetType, RelationKind
from attacksurf.domain.findings import FindingStatus, Severity
from attacksurf.domain.llm import LLMResult, LLMUnavailable, Message
from attacksurf.domain.scans import JobStatus, ScanStatus
from attacksurf.infra.db.models import Asset, Finding, Job, LLMUsage, Org
from attacksurf.infra.db.models import OrgExposureSummary as Row
from attacksurf.infra.db.tenancy import scoped
from attacksurf.services import jobs, risk_chains, summary
from attacksurf.services.assets import record_asset, record_relation
from tests.fakes import FakeLLMProvider
from tests.helpers import make_settings
from tests.integration.factories import make_finding, make_scan
from tests.integration.services.test_triage_jobs import RecordingPipelineQueue

MODEL = "muse-spark-1.3"
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)


def _settings(budget: int = 500_000, *, model: str = MODEL) -> Settings:
    return make_settings(
        env="test",
        secret_key=SecretStr("test-secret-key"),
        llm_api_key=SecretStr("instance-key"),
        llm_model=model,
        llm_monthly_instance_token_budget=budget,
    )


def _make_org(session: Session, slug: str) -> Org:
    org = Org(name=slug, slug=slug)
    session.add(org)
    session.flush()
    return org


def _build_repo_subdomain_url_graph(
    session: Session, org_id: UUID
) -> tuple[Asset, Asset, Asset, Finding, Finding]:
    repo = record_asset(
        session, org_id, AssetType.REPO, "github.com/acme/api-client", source=AssetSource.USER
    )
    root = record_asset(session, org_id, AssetType.DOMAIN, "acme.example", source=AssetSource.USER)
    sub = record_asset(
        session,
        org_id,
        AssetType.SUBDOMAIN,
        "api.acme.example",
        source=AssetSource.DISCOVERED,
        parent_id=root.id,
    )
    url = record_asset(
        session,
        org_id,
        AssetType.URL,
        "https://api.acme.example/",
        source=AssetSource.DISCOVERED,
        parent_id=root.id,
    )
    url.details = {"technologies": [{"name": "Jenkins", "version": "2.346"}]}
    record_relation(session, org_id, repo.id, sub.id, RelationKind.REFERENCES)
    record_relation(session, org_id, sub.id, url.id, RelationKind.SERVES)
    f_code = make_finding(
        session,
        org_id,
        repo.id,
        rule_id="code.secrets.generic_api_key",
        title="Leaked API key for api.acme.example",
        severity=Severity.HIGH,
        location="src/client.py:12",
    )
    f_web = make_finding(
        session,
        org_id,
        url.id,
        rule_id="web.components.known_vulnerable",
        title="Jenkins 2.346 matches CISA KEV CVEs",
        severity=Severity.CRITICAL,
        location="/",
    )
    session.flush()
    return repo, sub, url, f_code, f_web


def _reply(
    finding_refs: list[str],
    asset_refs: list[str],
    *,
    extra_chain: CrossModuleRiskChain | None = None,
) -> str:
    chains = [
        CrossModuleRiskChain(
            title="Repo leaked key reaches KEV Jenkins endpoint",
            severity=Severity.CRITICAL,
            priority=TriagePriority.P1,
            finding_refs=finding_refs,
            asset_refs=asset_refs,
            why="Compromised key accesses an internet-facing KEV service.",
            remediation="Rotate the leaked key and upgrade Jenkins.",
        )
    ]
    if extra_chain is not None:
        chains.append(extra_chain)
    return OrgExposureSummary(
        headline="Repo secret connects to a KEV web endpoint.",
        summary="Cross-module risk spans code and web assets.",
        risk_chains=chains,
        next_actions=["Rotate the leaked API key immediately."],
    ).model_dump_json()


def test_repo_subdomain_url_fixture_yields_expected_chain_and_drops_hallucinated_id(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = _make_org(db_session, "chain-org")
    repo, sub, url, f_code, f_web = _build_repo_subdomain_url_graph(db_session, org.id)
    chain_input = risk_chains.build_org_risk_chains_input(db_session, org.id)
    assert len(chain_input.candidates) == 1
    cand = chain_input.candidates[0]
    f_ref_by_id = {f.finding_id: f.ref for f in cand.findings}
    a_ref_by_id = {a.asset_id: a.ref for a in cand.assets}

    provider = FakeLLMProvider(
        _reply(
            [f_ref_by_id[f_code.id], f_ref_by_id[f_web.id], "F99"],
            [a_ref_by_id[repo.id], a_ref_by_id[sub.id], a_ref_by_id[url.id], "A99"],
            extra_chain=CrossModuleRiskChain(
                title="Hallucinated chain",
                severity=Severity.HIGH,
                priority=TriagePriority.P2,
                finding_refs=[f_ref_by_id[f_code.id], "F88"],
                asset_refs=[a_ref_by_id[repo.id], "A88"],
                why="Invented IDs must be dropped.",
                remediation="None.",
            ),
        )
    )
    monkeypatch.setattr(risk_chains, "build_provider", lambda _cfg: provider)
    job = jobs.record_job(
        db_session, org_id=org.id, scan_id=None, stage=risk_chains.ORG_RISK_CHAINS_STAGE
    )
    db_session.commit()

    risk_chains.run_org_risk_chains(
        db_session, org.id, job.id, _settings(), retry_allowed=False, now=NOW
    )

    row = db_session.scalars(scoped(Row, org.id)).one()
    stored = risk_chains.stored_org_exposure_summary(row)
    assert stored is not None
    assert stored.prompt_version == ORG_RISK_CHAINS_PROMPT_VERSION
    assert len(stored.risk_chains) == 1
    chain = stored.risk_chains[0]
    assert chain.finding_ids == [f_code.id, f_web.id]
    assert chain.asset_ids == [repo.id, sub.id, url.id]
    assert chain.modules == ["code", "web"]
    # Findings are never created, altered, or closed.
    assert db_session.get_one(Finding, f_code.id).status is FindingStatus.OPEN
    assert db_session.get_one(Finding, f_web.id).status is FindingStatus.OPEN
    usage = db_session.scalars(scoped(LLMUsage, org.id)).one()
    assert usage.purpose == ORG_RISK_CHAINS_PURPOSE
    assert usage.success is True


def test_unchanged_graph_digest_hits_cache_and_force_reruns(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = _make_org(db_session, "cache-org")
    repo, sub, url, f_code, f_web = _build_repo_subdomain_url_graph(db_session, org.id)
    cand = risk_chains.build_org_risk_chains_input(db_session, org.id).candidates[0]
    f_refs = [
        next(f.ref for f in cand.findings if f.finding_id == fid) for fid in (f_code.id, f_web.id)
    ]
    a_refs = [
        next(a.ref for a in cand.assets if a.asset_id == aid) for aid in (repo.id, sub.id, url.id)
    ]
    provider = FakeLLMProvider(_reply(f_refs, a_refs), _reply(f_refs, a_refs))
    monkeypatch.setattr(risk_chains, "build_provider", lambda _cfg: provider)

    job1 = jobs.record_job(
        db_session, org_id=org.id, scan_id=None, stage=risk_chains.ORG_RISK_CHAINS_STAGE
    )
    db_session.commit()
    risk_chains.run_org_risk_chains(
        db_session, org.id, job1.id, _settings(), retry_allowed=False, now=NOW
    )
    job1.status = JobStatus.COMPLETED
    db_session.commit()
    assert len(provider.calls) == 1

    queue = RecordingPipelineQueue(db_session)
    assert (
        risk_chains.queue_org_risk_chains(db_session, queue, org.id, force=False, model=MODEL)
        is None
    )
    assert queue.enqueued == []

    # Even if a non-force job runs directly, unchanged digest skips the LLM call.
    job2 = jobs.record_job(
        db_session, org_id=org.id, scan_id=None, stage=risk_chains.ORG_RISK_CHAINS_STAGE
    )
    db_session.commit()
    risk_chains.run_org_risk_chains(
        db_session, org.id, job2.id, _settings(), retry_allowed=False, now=NOW
    )
    job2.status = JobStatus.COMPLETED
    db_session.commit()
    assert len(provider.calls) == 1

    # Forced refresh bypasses cache.
    job3 = jobs.record_job(
        db_session, org_id=org.id, scan_id=None, stage=risk_chains.ORG_RISK_CHAINS_STAGE
    )
    job3.parameters = {"force": True}
    db_session.commit()
    risk_chains.run_org_risk_chains(
        db_session, org.id, job3.id, _settings(), retry_allowed=False, now=NOW
    )
    assert len(provider.calls) == 2


def test_zero_candidates_clears_stale_summary_and_skips_job(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = _make_org(db_session, "empty-org")
    db_session.add(Row(org_id=org.id, graph_digest="a" * 64, summary={"headline": "old"}))
    job = jobs.record_job(
        db_session, org_id=org.id, scan_id=None, stage=risk_chains.ORG_RISK_CHAINS_STAGE
    )
    db_session.commit()
    provider = FakeLLMProvider()
    monkeypatch.setattr(risk_chains, "build_provider", lambda _cfg: provider)

    risk_chains.run_org_risk_chains(
        db_session, org.id, job.id, _settings(), retry_allowed=False, now=NOW
    )

    assert db_session.scalars(scoped(Row, org.id)).all() == []
    assert db_session.get_one(Job, job.id).status is JobStatus.SKIPPED
    assert provider.calls == []


def test_budget_exhausted_skips_and_unavailable_retries(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = _make_org(db_session, "budget-org")
    _build_repo_subdomain_url_graph(db_session, org.id)
    job = jobs.record_job(
        db_session, org_id=org.id, scan_id=None, stage=risk_chains.ORG_RISK_CHAINS_STAGE
    )
    db_session.commit()
    risk_chains.run_org_risk_chains(
        db_session, org.id, job.id, _settings(budget=0), retry_allowed=False, now=NOW
    )
    assert db_session.get_one(Job, job.id).status is JobStatus.SKIPPED

    job2 = jobs.record_job(
        db_session, org_id=org.id, scan_id=None, stage=risk_chains.ORG_RISK_CHAINS_STAGE
    )
    db_session.commit()
    provider = FakeLLMProvider(LLMUnavailable("rate limited"))
    monkeypatch.setattr(risk_chains, "build_provider", lambda _cfg: provider)
    with pytest.raises(LLMUnavailable):
        risk_chains.run_org_risk_chains(
            db_session, org.id, job2.id, _settings(), retry_allowed=True, now=NOW
        )
    usage = db_session.scalars(scoped(LLMUsage, org.id)).one()
    assert usage.success is False
    assert usage.purpose == ORG_RISK_CHAINS_PURPOSE


def test_queue_coalesces_active_job_and_tenant_isolates_orgs(db_session: Session) -> None:
    org_a = _make_org(db_session, "iso-a")
    org_b = _make_org(db_session, "iso-b")
    _build_repo_subdomain_url_graph(db_session, org_a.id)
    queue = RecordingPipelineQueue(db_session)

    first = risk_chains.queue_org_risk_chains(db_session, queue, org_a.id)
    second = risk_chains.queue_org_risk_chains(db_session, queue, org_a.id)
    assert first is not None
    assert second is not None
    assert first.id == second.id
    assert len(queue.enqueued) == 1

    # Org B has no connected candidates and cannot see Org A's graph.
    assert risk_chains.build_org_risk_chains_input(db_session, org_b.id).candidates == ()
    assert risk_chains.queue_org_risk_chains(db_session, queue, org_b.id) is None


def test_run_summary_queues_org_risk_chains_after_scan_summary(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan = make_scan(db_session, "trigger-org")
    scan.status = ScanStatus.COMPLETED
    _build_repo_subdomain_url_graph(db_session, scan.org_id)
    summary_job = jobs.record_job(db_session, org_id=scan.org_id, scan_id=scan.id, stage="summary")
    db_session.commit()

    fake_summary = (
        '{"headline": "Exposure ok.", "web_exposure": "", "key_risks": [], '
        '"risk_chains": [], "notable_assets": [], "changes": "Initial.", "next_actions": []}'
    )
    monkeypatch.setattr(summary, "build_provider", lambda _cfg: FakeLLMProvider(fake_summary))
    queue = RecordingPipelineQueue(db_session)
    summary.run_summary(
        db_session,
        scan.org_id,
        summary_job.id,
        _settings(),
        retry_allowed=False,
        queue=queue,
        now=NOW,
    )

    queued_tasks = [name for name, _org_id, _job_id in queue.enqueued]
    assert risk_chains.ORG_RISK_CHAINS_TASK_NAME in queued_tasks


def test_replacing_secret_finding_with_same_redacted_fields_invalidates_cache(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = _make_org(db_session, "secret-replace-org")
    repo, sub, url, f_code_old, f_web = _build_repo_subdomain_url_graph(db_session, org.id)
    f_code_old.location = f"secret:{'1' * 64}"
    db_session.commit()

    cand1 = risk_chains.build_org_risk_chains_input(db_session, org.id).candidates[0]
    f_refs1 = [
        next(f.ref for f in cand1.findings if f.finding_id == fid)
        for fid in (f_code_old.id, f_web.id)
    ]
    a_refs1 = [
        next(a.ref for a in cand1.assets if a.asset_id == aid) for aid in (repo.id, sub.id, url.id)
    ]
    provider = FakeLLMProvider(_reply(f_refs1, a_refs1))
    monkeypatch.setattr(risk_chains, "build_provider", lambda _cfg: provider)

    job1 = jobs.record_job(
        db_session, org_id=org.id, scan_id=None, stage=risk_chains.ORG_RISK_CHAINS_STAGE
    )
    db_session.commit()
    risk_chains.run_org_risk_chains(
        db_session, org.id, job1.id, _settings(), retry_allowed=False, now=NOW
    )
    assert len(provider.calls) == 1
    assert db_session.get_one(Job, job1.id).status is JobStatus.COMPLETED

    # Replace the secret finding with identical rule/title/severity and another secret hash.
    f_code_old.status = FindingStatus.FIXED
    f_code_old.fixed_at = NOW
    f_code_new = make_finding(
        db_session,
        org.id,
        repo.id,
        rule_id=f_code_old.rule_id,
        title=f_code_old.title,
        severity=f_code_old.severity,
        location=f"secret:{'2' * 64}",
    )
    db_session.commit()

    queue = RecordingPipelineQueue(db_session)
    job2 = risk_chains.queue_org_risk_chains(db_session, queue, org.id, force=False, model=MODEL)
    assert job2 is not None
    assert len(queue.enqueued) == 1

    cand2 = risk_chains.build_org_risk_chains_input(db_session, org.id).candidates[0]
    f_refs2 = [
        next(f.ref for f in cand2.findings if f.finding_id == fid)
        for fid in (f_code_new.id, f_web.id)
    ]
    a_refs2 = [
        next(a.ref for a in cand2.assets if a.asset_id == aid) for aid in (repo.id, sub.id, url.id)
    ]
    provider.replies.append(_reply(f_refs2, a_refs2))
    risk_chains.run_org_risk_chains(
        db_session, org.id, job2.id, _settings(), retry_allowed=False, queue=queue, now=NOW
    )

    assert len(provider.calls) == 2
    row = db_session.scalars(scoped(Row, org.id)).one()
    stored = risk_chains.stored_org_exposure_summary(row)
    assert stored is not None
    assert stored.risk_chains[0].finding_ids == [f_code_new.id, f_web.id]
    # Unchanged after second run: no extra follow-up job is queued.
    assert len(queue.enqueued) == 1


class _CallbackProvider:
    def __init__(self, inner: FakeLLMProvider, on_call: Callable[[], object]) -> None:
        self._inner = inner
        self._on_call = on_call

    def complete[T: BaseModel](
        self,
        messages: Sequence[Message],
        *,
        schema: type[T],
        max_tokens: int,
    ) -> LLMResult[T]:
        self._on_call()
        return self._inner.complete(messages, schema=schema, max_tokens=max_tokens)


def test_refresh_requested_during_running_job_queues_followup_after_completion(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = _make_org(db_session, "overlap-org")
    repo, sub, url, f_code, f_web = _build_repo_subdomain_url_graph(db_session, org.id)
    cand = risk_chains.build_org_risk_chains_input(db_session, org.id).candidates[0]
    f_refs = [
        next(f.ref for f in cand.findings if f.finding_id == fid) for fid in (f_code.id, f_web.id)
    ]
    a_refs = [
        next(a.ref for a in cand.assets if a.asset_id == aid) for aid in (repo.id, sub.id, url.id)
    ]
    queue = RecordingPipelineQueue(db_session)

    # Queued job upgraded with manual force=True without creating a duplicate job.
    queued_job = risk_chains.queue_org_risk_chains(db_session, queue, org.id, force=False)
    assert queued_job is not None
    upgraded = risk_chains.queue_org_risk_chains(db_session, queue, org.id, force=True)
    assert upgraded is not None
    assert upgraded.id == queued_job.id
    assert (db_session.get_one(Job, queued_job.id).parameters or {}).get("force") is True
    assert len(queue.enqueued) == 1

    # Simulate an automatic refresh arriving while job1 is RUNNING and the graph changed.
    job1 = db_session.get_one(Job, queued_job.id)
    job1.status = JobStatus.RUNNING
    job1.parameters = None
    db_session.commit()
    coalesced: list[Job | None] = []

    def mutate_and_refresh() -> None:
        make_finding(
            db_session,
            org.id,
            url.id,
            rule_id="web.headers.csp_missing",
            title="Missing CSP header",
            severity=Severity.LOW,
        )
        db_session.commit()
        coalesced.append(risk_chains.queue_org_risk_chains(db_session, queue, org.id, force=False))

    monkeypatch.setattr(
        risk_chains,
        "build_provider",
        lambda _cfg: _CallbackProvider(FakeLLMProvider(_reply(f_refs, a_refs)), mutate_and_refresh),
    )
    risk_chains.run_org_risk_chains(
        db_session, org.id, job1.id, _settings(), retry_allowed=False, queue=queue, now=NOW
    )

    assert len(coalesced) == 1
    assert coalesced[0] is not None
    assert coalesced[0].id == job1.id
    assert db_session.get_one(Job, job1.id).status is JobStatus.COMPLETED
    assert len(queue.enqueued) == 2
    followup_id = queue.enqueued[1][2]
    followup = db_session.get_one(Job, followup_id)
    assert followup.status is JobStatus.QUEUED
    assert followup.parameters is None

    # Simulate a manual force=True refresh during a RUNNING job with no graph change.
    followup.status = JobStatus.RUNNING
    db_session.commit()
    monkeypatch.setattr(
        risk_chains,
        "build_provider",
        lambda _cfg: _CallbackProvider(
            FakeLLMProvider(_reply(f_refs, a_refs)),
            lambda: risk_chains.queue_org_risk_chains(db_session, queue, org.id, force=True),
        ),
    )
    risk_chains.run_org_risk_chains(
        db_session, org.id, followup.id, _settings(), retry_allowed=False, queue=queue, now=NOW
    )

    assert db_session.get_one(Job, followup.id).status is JobStatus.COMPLETED
    assert len(queue.enqueued) == 3
    forced_followup = db_session.get_one(Job, queue.enqueued[2][2])
    assert forced_followup.parameters == {"force": True}

    # Completing with no graph change and no pending refresh queues no further job.
    forced_followup.status = JobStatus.RUNNING
    db_session.commit()
    monkeypatch.setattr(
        risk_chains, "build_provider", lambda _cfg: FakeLLMProvider(_reply(f_refs, a_refs))
    )
    risk_chains.run_org_risk_chains(
        db_session,
        org.id,
        forced_followup.id,
        _settings(),
        retry_allowed=False,
        queue=queue,
        now=NOW,
    )
    assert db_session.get_one(Job, forced_followup.id).status is JobStatus.COMPLETED
    assert len(queue.enqueued) == 3


def test_model_change_invalidates_enqueue_cache_check(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = _make_org(db_session, "model-change-org")
    repo, sub, url, f_code, f_web = _build_repo_subdomain_url_graph(db_session, org.id)
    cand = risk_chains.build_org_risk_chains_input(db_session, org.id).candidates[0]
    f_refs = [
        next(f.ref for f in cand.findings if f.finding_id == fid) for fid in (f_code.id, f_web.id)
    ]
    a_refs = [
        next(a.ref for a in cand.assets if a.asset_id == aid) for aid in (repo.id, sub.id, url.id)
    ]
    provider = FakeLLMProvider(_reply(f_refs, a_refs), _reply(f_refs, a_refs))
    monkeypatch.setattr(risk_chains, "build_provider", lambda _cfg: provider)

    job1 = jobs.record_job(
        db_session, org_id=org.id, scan_id=None, stage=risk_chains.ORG_RISK_CHAINS_STAGE
    )
    db_session.commit()
    risk_chains.run_org_risk_chains(
        db_session, org.id, job1.id, _settings(model=MODEL), retry_allowed=False, now=NOW
    )
    assert len(provider.calls) == 1

    queue = RecordingPipelineQueue(db_session)
    assert (
        risk_chains.queue_org_risk_chains(db_session, queue, org.id, force=False, model=MODEL)
        is None
    )
    assert queue.enqueued == []

    # Changing the configured model must invalidate the enqueue cache check.
    new_model = "claude-opus-4-6"
    job2 = risk_chains.queue_org_risk_chains(
        db_session, queue, org.id, force=False, model=new_model
    )
    assert job2 is not None
    assert len(queue.enqueued) == 1
    risk_chains.run_org_risk_chains(
        db_session, org.id, job2.id, _settings(model=new_model), retry_allowed=False, now=NOW
    )
    assert len(provider.calls) == 2
    row = db_session.scalars(scoped(Row, org.id)).one()
    stored = risk_chains.stored_org_exposure_summary(row)
    assert stored is not None
    assert stored.model == new_model

    # Omitting `model` defers the cache decision to the worker instead of skipping.
    deferred = risk_chains.queue_org_risk_chains(db_session, queue, org.id, force=False)
    assert deferred is not None
    assert len(queue.enqueued) == 2


def _seed_concurrent_org(factory: sessionmaker[Session]) -> UUID:
    with factory() as setup:
        org = _make_org(setup, "concurrent-queue-org")
        _build_repo_subdomain_url_graph(setup, org.id)
        setup.commit()
        return org.id


def _delete_org(factory: sessionmaker[Session], org_id: UUID) -> None:
    with factory() as cleanup:
        cleanup.execute(delete(Org).where(Org.id == org_id))
        cleanup.commit()


def _threaded_queue_worker(
    factory: sessionmaker[Session],
    org_id: UUID,
    *,
    lock: threading.Lock,
    returned_ids: list[UUID | None],
    total_enqueued: list[tuple[str, UUID, UUID]],
    errors: list[BaseException],
) -> None:
    try:
        with factory() as session:
            q = RecordingPipelineQueue(session)
            job = risk_chains.queue_org_risk_chains(session, q, org_id, force=False, model=MODEL)
            with lock:
                returned_ids.append(job.id if job is not None else None)
                total_enqueued.extend(q.enqueued)
    except BaseException as exc:
        with lock:
            errors.append(exc)


def _active_risk_chain_jobs(factory: sessionmaker[Session], org_id: UUID) -> list[Job]:
    with factory() as check:
        return list(
            check.scalars(
                select(Job).where(
                    Job.org_id == org_id, Job.stage == risk_chains.ORG_RISK_CHAINS_STAGE
                )
            ).all()
        )


def test_queue_org_risk_chains_serializes_concurrent_creations(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    factory = sessionmaker(bind=db_engine)
    org_id = _seed_concurrent_org(factory)

    entered = threading.Event()
    release = threading.Event()
    create_calls = 0
    lock = threading.Lock()
    real_create_job = jobs.create_job

    def pausing_create_job(session: Session, queue: RecordingPipelineQueue, **kwargs: Any) -> Job:
        nonlocal create_calls
        with lock:
            create_calls += 1
            first = create_calls == 1
        if first:
            entered.set()
            assert release.wait(15), "the test never released the first job creation"
        return real_create_job(session, queue, **kwargs)

    monkeypatch.setattr(jobs, "create_job", pausing_create_job)
    errors: list[BaseException] = []
    returned_ids: list[UUID | None] = []
    total_enqueued: list[tuple[str, UUID, UUID]] = []
    kwargs: dict[str, Any] = {
        "lock": lock,
        "returned_ids": returned_ids,
        "total_enqueued": total_enqueued,
        "errors": errors,
    }
    try:
        t1 = threading.Thread(
            target=_threaded_queue_worker, args=(factory, org_id), kwargs=kwargs, daemon=True
        )
        t2 = threading.Thread(
            target=_threaded_queue_worker, args=(factory, org_id), kwargs=kwargs, daemon=True
        )
        t1.start()
        assert entered.wait(15), f"T1 never reached create_job: {errors}"
        t2.start()
        time.sleep(0.3)
        with lock:
            assert create_calls == 1
        release.set()
        t1.join(15)
        t2.join(15)
        assert not t1.is_alive()
        assert not t2.is_alive()
        assert not errors, errors
        assert len(returned_ids) == 2
        assert returned_ids[0] is not None
        assert returned_ids[0] == returned_ids[1]
        assert len(total_enqueued) == 1
        active_jobs = _active_risk_chain_jobs(factory, org_id)
        assert len(active_jobs) == 1
        assert not (active_jobs[0].parameters or {}).get("refresh_requested")
    finally:
        _delete_org(factory, org_id)

"""Integration tests for repository AI risk summary execution and views (#100, ADR 0042)."""

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import pytest
from pydantic import SecretStr
from sqlalchemy import func
from sqlalchemy.orm import Session

from attacksurf.ai.repo_summary import REPO_SUMMARY_PROMPT_VERSION
from attacksurf.ai.schemas import (
    FalsePositiveLikelihood,
    KeyRisk,
    RepoSummary,
    SecretRotationItem,
    StoredTriage,
    TriagePriority,
)
from attacksurf.ai.summary import SUMMARY_PURPOSE
from attacksurf.ai.triage import TRIAGE_CODE_PROMPT_VERSION, code_context_digest
from attacksurf.config import Settings
from attacksurf.domain.assets import AssetSource, AssetType, RelationKind
from attacksurf.domain.findings import Confidence, FindingStatus, Severity
from attacksurf.domain.llm import Completion, KeySource, LLMConfig, ProviderKind, TokenUsage
from attacksurf.domain.scans import JobStatus, ScanStatus, ScanTrigger
from attacksurf.infra.db.models import (
    Asset,
    Finding,
    FindingObservation,
    Job,
    LLMUsage,
    Org,
    Scan,
)
from attacksurf.infra.db.tenancy import scoped
from attacksurf.services import notifications, summary, summary_views, triage
from attacksurf.services.analysis_scans import _merge_repo_summary_inventory
from attacksurf.services.assets import record_asset, record_relation
from tests.fakes import FakeLLMProvider
from tests.helpers import make_settings
from tests.integration.factories import make_finding, make_org

MODEL = "claude-sonnet-4-5"
_CONFIG = LLMConfig(
    provider=ProviderKind.ANTHROPIC,
    model=MODEL,
    api_key=SecretStr("instance-key"),
    source=KeySource.INSTANCE,
)


def _settings(budget: int = 500_000) -> Settings:
    return make_settings(
        env="test",
        secret_key=SecretStr("test-secret-key"),
        llm_api_key=SecretStr("instance-key"),
        llm_model=MODEL,
        llm_monthly_instance_token_budget=budget,
    )


def _repo_scan(session: Session, name: str = "acme") -> tuple[Org, Asset, Scan]:
    org = make_org(session, f"{name}-org")
    repo = record_asset(
        session,
        org.id,
        AssetType.REPO,
        f"github.com/{name}/checkout",
        source=AssetSource.USER,
    )
    repo.details = {
        "languages": ["Python", "TypeScript"],
        "secrets_scan": {
            "format": "git_pack",
            "files": 95,
            "total_bytes": 42_000,
            "history_scanned": True,
        },
        "deps_scan": {
            "ecosystems": ["PyPI"],
            "frameworks": ["Flask"],
            "manifest_paths": ["pyproject.toml"],
        },
        "repo_inventory": {
            "manifests": ["pyproject.toml", "Dockerfile", ".github/workflows/deploy.yml"],
            "entrypoints": [
                {"path": "Dockerfile", "exposed_ports": ["8000"], "command": "gunicorn"}
            ],
            "ci_deploy_targets": [
                {
                    "path": ".github/workflows/deploy.yml",
                    "job": "deploy",
                    "environment": "production",
                    "actions": ["aws-actions/configure-aws-credentials"],
                }
            ],
        },
        "static_references": {"info_only": ["https://external.example/webhook"]},
    }
    scan = Scan(
        org_id=org.id,
        root_asset_id=repo.id,
        profile="code",
        status=ScanStatus.COMPLETED,
        triggered_by=ScanTrigger.USER,
        stats={"revision": "a" * 40},
        started_at=datetime(2026, 12, 11, 18, 0, tzinfo=UTC),
        finished_at=datetime(2026, 12, 11, 18, 5, tzinfo=UTC),
    )
    session.add(scan)
    session.flush()
    return org, repo, scan


def _observed(session: Session, scan: Scan, asset_id: UUID, **fields: Any) -> Finding:
    finding = make_finding(session, scan.org_id, asset_id, **fields)
    session.add(
        FindingObservation(
            org_id=scan.org_id,
            finding_id=finding.id,
            scan_id=scan.id,
            severity=finding.severity,
            suppressed=False,
        )
    )
    session.flush()
    return finding


def _summary_job(session: Session, scan: Scan) -> Job:
    job = Job(
        org_id=scan.org_id,
        scan_id=scan.id,
        asset_id=scan.root_asset_id,
        stage="summary",
        scanner="ai.summarize",
        status=JobStatus.QUEUED,
    )
    session.add(job)
    session.commit()
    return job


def test_run_summary_generates_and_stores_repo_summary_with_real_ids(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org, repo, scan = _repo_scan(db_session)
    domain = record_asset(
        db_session, org.id, AssetType.DOMAIN, "checkout.acme.example", source=AssetSource.USER
    )
    record_relation(
        db_session,
        org.id,
        repo.id,
        domain.id,
        RelationKind.REFERENCES,
        seen_at=datetime(2026, 12, 11, 18, 1, tzinfo=UTC),
    )

    secret = _observed(
        db_session,
        scan,
        repo.id,
        rule_id="code.secrets.aws_access_key",
        title="AWS access key committed",
        severity=Severity.CRITICAL,
        location="app/config/prod.py:12",
    )
    secret.ai_triage = StoredTriage(
        priority=TriagePriority.P1,
        adjusted_severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        false_positive_likelihood=FalsePositiveLikelihood.LOW,
        rationale="Production key in config/prod.py.",
        exploitability="Direct AWS API access.",
        remediation_steps=["Revoke key in IAM."],
        prompt_version=TRIAGE_CODE_PROMPT_VERSION,
        provider=ProviderKind.ANTHROPIC,
        model=MODEL,
        cache_key=triage.finding_cache_key(
            secret,
            MODEL,
            context_digest=code_context_digest(False),
            prompt_version=TRIAGE_CODE_PROMPT_VERSION,
        ),
        code_snippets=False,
        triaged_at=datetime(2026, 12, 11, 18, 6, tzinfo=UTC),
    ).model_dump(mode="json")

    sast = _observed(
        db_session,
        scan,
        repo.id,
        rule_id="code.sast.sql_injection",
        title="SQL injection in query builder",
        severity=Severity.HIGH,
        location="app/db.py:44",
    )
    job = _summary_job(db_session, scan)

    reply = RepoSummary(
        headline="Production AWS key committed in checkout repository.",
        overview="Python Flask and TypeScript service (95 files).",
        exposed_surfaces=(
            "Flask API on port 8000 deployed to production; references checkout.acme.example."
        ),
        top_risks=[
            KeyRisk(finding_ref="F1", why="AWS access key committed in prod config."),
            KeyRisk(finding_ref="F2", why="SQL injection in app/db.py."),
            KeyRisk(finding_ref="F99", why="Hallucinated ref must be dropped."),
        ],
        secrets_to_rotate=[
            SecretRotationItem(
                finding_ref="F1",
                target="AWS access key in app/config/prod.py",
                urgency="Rotate immediately.",
            ),
            SecretRotationItem(
                finding_ref="F2",
                target="Non-secret SAST ref must be dropped",
                urgency="Invalid.",
            ),
        ],
        changes="Initial scan.",
        next_actions=["Rotate AWS access key.", "Fix SQL injection."],
    )
    fake_provider = FakeLLMProvider(
        Completion(
            reply.model_dump_json(),
            TokenUsage(input_tokens=400, output_tokens=150),
        )
    )
    monkeypatch.setattr(summary, "build_provider", lambda _cfg: fake_provider)

    summary.run_summary(db_session, org.id, job.id, _settings(), retry_allowed=True)

    db_session.refresh(scan)
    stored = summary.stored_repo_summary(scan)
    assert stored is not None
    assert stored.kind == "repo"
    assert stored.prompt_version == REPO_SUMMARY_PROMPT_VERSION
    assert stored.headline == reply.headline
    assert [r.finding_id for r in stored.top_risks] == [secret.id, sast.id]
    assert [s.finding_id for s in stored.secrets_to_rotate] == [secret.id]
    assert summary.stored_summary(scan) is None
    assert notifications._summary_headline(scan) == reply.headline

    usage_count = db_session.scalar(
        scoped(LLMUsage, org.id)
        .with_only_columns(func.count(LLMUsage.id))
        .where(LLMUsage.purpose == SUMMARY_PURPOSE)
    )
    assert usage_count == 1

    # Redelivery is idempotent and does not call the LLM a second time.
    summary.run_summary(db_session, org.id, job.id, _settings(), retry_allowed=True)
    assert len(fake_provider.calls) == 1

    # Summary views resolve links and enforce tenant isolation.
    latest_scan_id, view = summary_views.get_latest_repo_summary(db_session, org.id, repo.id)
    assert latest_scan_id == scan.id
    assert view is not None
    assert view.is_repo is True
    assert view.repo_summary is not None
    assert [r.finding_id for r in view.key_risks] == [secret.id, sast.id]
    assert [s.finding_id for s in view.secrets_to_rotate] == [secret.id]
    assert view.secrets_to_rotate[0].location == "app/config/prod.py:12"

    other_org = make_org(db_session, "bob-org")
    assert summary_views.get_latest_repo_summary(db_session, other_org.id, repo.id) == (None, None)


def test_build_repo_summary_input_excludes_suppressed_and_closed_findings(
    db_session: Session,
) -> None:
    org, repo, scan = _repo_scan(db_session, name="supp")
    active = _observed(
        db_session,
        scan,
        repo.id,
        rule_id="code.secrets.generic_api_key",
        title="Active secret",
        severity=Severity.HIGH,
        location="src/env.py:10",
    )
    _observed(
        db_session,
        scan,
        repo.id,
        rule_id="code.secrets.generic_api_key",
        title="Fixed secret",
        severity=Severity.CRITICAL,
        status=FindingStatus.FIXED,
        location="src/old.py:1",
    )
    suppressed = _observed(
        db_session,
        scan,
        repo.id,
        rule_id="code.secrets.generic_api_key",
        title="Suppressed secret",
        severity=Severity.CRITICAL,
        location="tests/test.py:2",
    )
    suppressed.suppressed = True
    suppressed.suppression_reason = "gitleaksignore"
    db_session.flush()

    repo_input = summary.build_repo_summary_input(db_session, org.id, scan.id)
    assert [f.finding_id for f in repo_input.findings] == [active.id]
    assert repo_input.facts.languages == ("Python", "TypeScript")
    assert repo_input.facts.frameworks == ("Flask",)
    assert repo_input.facts.history_scanned is True
    assert len(repo_input.facts.entrypoints) == 1
    assert len(repo_input.facts.ci_deploy_targets) == 1
    assert repo_input.facts.external_references == ("https://external.example/webhook",)


def test_build_repo_summary_input_uses_scan_snapshot_when_asset_details_change(
    db_session: Session,
) -> None:
    org, repo, scan = _repo_scan(db_session, name="snap")
    _merge_repo_summary_inventory(
        scan,
        {
            "languages": ["Python"],
            "repo_inventory": {
                "manifests": ["pyproject.toml", "Dockerfile"],
                "entrypoints": [
                    {"path": "Dockerfile", "exposed_ports": ["8000"], "command": "gunicorn"}
                ],
                "ci_deploy_targets": [],
            },
            "deps_scan": {
                "ecosystems": ["PyPI"],
                "frameworks": ["Flask"],
                "manifest_paths": ["pyproject.toml"],
                "extraction": {"files": 40, "total_bytes": 12_000},
            },
            "secrets_scan": {"files": 40, "total_bytes": 12_000, "history_scanned": False},
        },
    )
    # Simulate a newer scan overwriting Asset.details before the older scan's summary runs.
    repo.details = {
        "languages": ["Go"],
        "secrets_scan": {"files": 200, "total_bytes": 99_000, "history_scanned": True},
        "deps_scan": {
            "ecosystems": ["Go"],
            "frameworks": ["Gin"],
            "manifest_paths": ["go.mod"],
        },
        "repo_inventory": {
            "manifests": ["go.mod", "Dockerfile"],
            "entrypoints": [{"path": "Dockerfile", "exposed_ports": ["9090"], "command": "server"}],
            "ci_deploy_targets": [],
        },
        "static_references": {"info_only": ["https://newer.example/hook"]},
    }
    db_session.flush()

    repo_input = summary.build_repo_summary_input(db_session, org.id, scan.id)
    assert repo_input.facts.languages == ("Python",)
    assert repo_input.facts.ecosystems == ("PyPI",)
    assert repo_input.facts.frameworks == ("Flask",)
    assert repo_input.facts.files == 40
    assert repo_input.facts.history_scanned is False
    assert [ep.command for ep in repo_input.facts.entrypoints] == ["gunicorn"]
    assert [ep.exposed_ports for ep in repo_input.facts.entrypoints] == [("8000",)]
    assert repo_input.facts.external_references == ()

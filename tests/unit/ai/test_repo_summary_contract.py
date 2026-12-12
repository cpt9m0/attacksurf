"""Repository risk summary AI contract, validation, and leak-prevention tests (#100)."""

import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr, ValidationError

from attacksurf.ai.repo_summary import (
    MAX_REPO_SUMMARY_FINDINGS,
    REPO_SUMMARY_PROMPT_VERSION,
    RepoDeployTarget,
    RepoEntrypoint,
    RepoFacts,
    RepoSummaryFinding,
    RepoSummaryFindingTriage,
    RepoSummaryInput,
    build_repo_summary_messages,
    summarize_repo,
    validate_repo_summary,
)
from attacksurf.ai.schemas import (
    FalsePositiveLikelihood,
    KeyRisk,
    RepoSummary,
    SecretRotationItem,
    TriagePriority,
)
from attacksurf.domain.findings import Severity
from attacksurf.domain.llm import KeySource, LLMConfig, ProviderKind
from tests.fakes import FakeLLMProvider

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "fixtures" / "ai" / "repo_summary_schema.json"
NOW = datetime(2026, 12, 11, 20, 0, tzinfo=UTC)
_CONFIG = LLMConfig(
    provider=ProviderKind.ANTHROPIC,
    model="claude-sonnet-4-5",
    api_key=SecretStr("test-key"),
    source=KeySource.INSTANCE,
)


def _sample_input(
    *,
    secret_id: UUID | None = None,
    sast_id: UUID | None = None,
    title: str = "AWS access key committed",
    location: str = "app/config/prod.py:12",
    rationale: str = "Live AWS credential outside tests.",
) -> RepoSummaryInput:
    f1 = secret_id or uuid4()
    f2 = sast_id or uuid4()
    return RepoSummaryInput(
        repo_name="github.com/acme/checkout-service",
        source="github",
        revision="3f786850e387550fdab836ed7e6dc881de23001b",
        facts=RepoFacts(
            files=120,
            total_bytes=256_000,
            languages=("Python", "TypeScript"),
            ecosystems=("PyPI", "npm"),
            frameworks=("Flask", "React"),
            manifests=("pyproject.toml", "Dockerfile", ".github/workflows/deploy.yml"),
            entrypoints=(
                RepoEntrypoint(
                    path="Dockerfile",
                    exposed_ports=("8000",),
                    command="gunicorn",
                ),
            ),
            ci_deploy_targets=(
                RepoDeployTarget(
                    path=".github/workflows/deploy.yml",
                    job="deploy-prod",
                    environment="production",
                    actions=("aws-actions/configure-aws-credentials",),
                ),
            ),
            linked_assets=("api.acme.example (subdomain)",),
            external_references=("https://status.acme.example/health",),
            history_scanned=True,
        ),
        changes=None,
        findings=(
            RepoSummaryFinding(
                ref="F1",
                finding_id=f1,
                rule_id="code.secrets.aws_access_key",
                category="secrets",
                title=title,
                severity=Severity.CRITICAL,
                location=location,
                triage=RepoSummaryFindingTriage(
                    priority=TriagePriority.P1,
                    adjusted_severity=Severity.CRITICAL,
                    false_positive_likelihood=FalsePositiveLikelihood.LOW,
                    rationale=rationale,
                    likely_test_or_example=False,
                ),
            ),
            RepoSummaryFinding(
                ref="F2",
                finding_id=f2,
                rule_id="code.sast.python_sql_injection",
                category="sast",
                title="SQL string formatting in order handler",
                severity=Severity.HIGH,
                location="app/orders/views.py:42",
                triage=RepoSummaryFindingTriage(
                    priority=TriagePriority.P2,
                    adjusted_severity=Severity.HIGH,
                    false_positive_likelihood=FalsePositiveLikelihood.LOW,
                    rationale="User-controlled order_id reaches raw cursor.execute().",
                    likely_test_or_example=False,
                ),
            ),
        ),
    )


def test_repo_summary_schema_matches_pinned_snapshot() -> None:
    expected = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert RepoSummary.model_json_schema() == expected


def test_repo_summary_schema_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        RepoSummary.model_validate(
            {
                "headline": "Short headline.",
                "overview": "Python Flask repo.",
                "exposed_surfaces": "",
                "top_risks": [],
                "secrets_to_rotate": [],
                "changes": "Initial scan.",
                "next_actions": [],
                "unexpected": "nope",
            }
        )


def test_validate_repo_summary_keeps_only_real_finding_ids_and_secret_category_for_rotation() -> (
    None
):
    secret_id = uuid4()
    sast_id = uuid4()
    summary_input = _sample_input(secret_id=secret_id, sast_id=sast_id)

    reply = RepoSummary(
        headline="Critical AWS secret and SQL injection in checkout-service.",
        overview="Python Flask and TypeScript React service.",
        exposed_surfaces="Flask API on port 8000 deployed via GitHub Actions to production.",
        top_risks=[
            KeyRisk(finding_ref="F1", why="Exposed AWS credential."),
            KeyRisk(finding_ref="F99", why="Hallucinated finding ref."),
            KeyRisk(finding_ref="F1", why="Duplicate ref must be dropped."),
            KeyRisk(finding_ref="F2", why="SQL injection in order handler."),
        ],
        secrets_to_rotate=[
            SecretRotationItem(
                finding_ref="F1",
                target="AWS access key in app/config/prod.py",
                urgency="Rotate immediately in IAM.",
            ),
            SecretRotationItem(
                finding_ref="F2",
                target="Non-secret SAST finding must be dropped",
                urgency="Invalid rotation entry.",
            ),
            SecretRotationItem(
                finding_ref="F88",
                target="Hallucinated secret ref",
                urgency="Must be dropped.",
            ),
            SecretRotationItem(
                finding_ref="F1",
                target="Duplicate secret ref",
                urgency="Must be dropped.",
            ),
        ],
        changes="Initial scan.",
        next_actions=["Rotate AWS access key.", "Parameterize SQL query."],
    )

    validated = validate_repo_summary(summary_input, reply)
    assert [r.finding_id for r in validated.top_risks] == [secret_id, sast_id]
    assert [s.finding_id for s in validated.secrets_to_rotate] == [secret_id]

    stored = validated.to_stored(
        prompt_version=REPO_SUMMARY_PROMPT_VERSION, config=_CONFIG, generated_at=NOW
    )
    assert stored.kind == "repo"
    assert [r.finding_id for r in stored.top_risks] == [secret_id, sast_id]
    assert [s.finding_id for s in stored.secrets_to_rotate] == [secret_id]


def test_build_repo_summary_messages_redacts_secrets_and_hides_database_ids() -> None:
    secret_id = uuid4()
    sast_id = uuid4()
    fake_aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_token = "ghp_" + "1234567890" + "abcdefghijklmnopqr"
    summary_input = _sample_input(
        secret_id=secret_id,
        sast_id=sast_id,
        title=f"Leaked key {fake_aws_key}",
        rationale=f"Found token {fake_token} in config.",
    )

    messages = build_repo_summary_messages(summary_input)
    joined = "\n".join(msg.content for msg in messages)

    assert str(secret_id) not in joined
    assert str(sast_id) not in joined
    assert fake_aws_key not in joined
    assert fake_token not in joined
    assert "<scan_data>" in joined
    assert "\\u003credacted:" in joined
    raw_json = messages[1].content.split("<scan_data>\n", 1)[1].split("\n</scan_data>", 1)[0]
    decoded = json.loads(raw_json)
    assert "<redacted:" in decoded["findings"][0]["title"]
    assert "<redacted:" in decoded["findings"][0]["triage"]["rationale"]
    assert "gunicorn" in joined
    assert "aws-actions/configure-aws-credentials" in joined


def test_summarize_repo_calls_fake_provider_with_repo_summary_schema() -> None:
    summary_input = _sample_input()
    reply = RepoSummary(
        headline="Critical AWS secret in checkout-service.",
        overview="Python Flask and TypeScript React service.",
        exposed_surfaces="Dockerfile exposes 8000 via gunicorn.",
        top_risks=[KeyRisk(finding_ref="F1", why="Active production secret.")],
        secrets_to_rotate=[
            SecretRotationItem(
                finding_ref="F1",
                target="AWS key in app/config/prod.py",
                urgency="Rotate immediately.",
            )
        ],
        changes="Initial scan.",
        next_actions=["Rotate AWS access key."],
    )
    provider = FakeLLMProvider(reply.model_dump_json())
    result = summarize_repo(provider, summary_input)
    assert result.parsed == reply
    assert len(provider.calls) == 1
    assert provider.calls[0].schema is RepoSummary


def test_repo_summary_input_validates_finding_caps_and_unique_refs() -> None:
    too_many = tuple(
        RepoSummaryFinding(
            ref=f"F{i}",
            finding_id=uuid4(),
            rule_id="code.sast.rule",
            category="sast",
            title="Finding",
            severity=Severity.MEDIUM,
            location="app.py:1",
        )
        for i in range(1, MAX_REPO_SUMMARY_FINDINGS + 2)
    )
    with pytest.raises(ValueError, match="at most 25"):
        RepoSummaryInput(
            repo_name="upload/app.zip",
            source="upload",
            revision=None,
            facts=RepoFacts(),
            changes=None,
            findings=too_many,
        )

    dup_id = uuid4()
    with pytest.raises(ValueError, match="unique"):
        RepoSummaryInput(
            repo_name="upload/app.zip",
            source="upload",
            revision=None,
            facts=RepoFacts(),
            changes=None,
            findings=(
                RepoSummaryFinding(
                    ref="F1",
                    finding_id=dup_id,
                    rule_id="code.sast.a",
                    category="sast",
                    title="A",
                    severity=Severity.HIGH,
                    location="a.py:1",
                ),
                RepoSummaryFinding(
                    ref="F1",
                    finding_id=uuid4(),
                    rule_id="code.sast.b",
                    category="sast",
                    title="B",
                    severity=Severity.HIGH,
                    location="b.py:1",
                ),
            ),
        )

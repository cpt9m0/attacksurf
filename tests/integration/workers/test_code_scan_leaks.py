"""Acceptance tests: secrets never leak from code scans, and rescans dedupe (#212, ADR 0035)."""

import hashlib
import io
import json
import secrets
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import pytest
import structlog
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from attacksurf.ai.triage import prepare_triage
from attacksurf.domain.artifacts import ArtifactPolicy
from attacksurf.domain.events import DomainEvent
from attacksurf.domain.findings import FindingStatus
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scans import ScanStatus
from attacksurf.infra.crypto import HmacSecretHasher
from attacksurf.infra.db.models import Evidence, Finding, Job, Org, OrgSettings, Scan, User
from attacksurf.infra.queue import queue_for
from attacksurf.infra.scope_guard import ScopeGuard, UnverifiedOwnership
from attacksurf.scanners.code import config as _code_config  # noqa: F401
from attacksurf.scanners.code import deps as _code_deps  # noqa: F401
from attacksurf.scanners.code import sast as _code_sast  # noqa: F401
from attacksurf.scanners.code import secrets as _code_secrets  # noqa: F401
from attacksurf.scanners.registry import registry
from attacksurf.services import (
    code_scans,
    finding_views,
    jobs,
    repos,
    scan_diff,
    scans,
    summary,
    triage,
)
from attacksurf.services import (
    findings as findings_service,
)
from attacksurf.services.finding_views import FindingFilter
from attacksurf.web import export as export_module
from attacksurf.workers.app import app
from tests.fakes import FakeArtifactStore, FakeLLMProvider, FakeQueue
from tests.helpers import make_settings
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

ZIP = (Path(__file__).resolve().parents[2] / "fixtures" / "archives" / "ok.zip").read_bytes()
POLICY = ArtifactPolicy(max_bytes=1024 * 1024, org_quota_bytes=4 * 1024 * 1024, retention_hours=0)
_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def _runtime_aws_key() -> str:
    return "AKIA" + "".join(secrets.choice(_ALPHABET) for _ in range(16))


_CLEAN_CONFIG = json.dumps(
    {
        "version": 1,
        "status": "ok",
        "extraction": {
            "format": "zip",
            "files": 1,
            "total_bytes": 64,
            "skipped": 0,
            "skipped_sample": [],
        },
        "findings": [],
        "skipped_files": {"vendored": 0, "generated": 0, "minified": 0, "large": 0},
        "findings_truncated": False,
        "capped_rules": [],
    }
).encode("utf-8")


_CLEAN_SAST = json.dumps(
    {
        "version": 1,
        "status": "ok",
        "engine": "opengrep",
        "engine_version": "2.0.0",
        "extraction": {
            "format": "zip",
            "files": 1,
            "total_bytes": 64,
            "skipped": 0,
            "skipped_sample": [],
        },
        "skipped_files": {"vendored": 0, "minified": 0, "generated": 0, "large": 0},
        "findings": [],
        "findings_truncated": False,
        "capped_rules": [],
    }
).encode("utf-8")


def _clean_deps() -> bytes:
    return json.dumps(
        {
            "version": 1,
            "status": "ok",
            "osv_snapshot": {
                "snapshot_id": "20261201T034500Z-fixture1",
                "synced_at": datetime.now(UTC).isoformat(),
                "sha256": "a" * 64,
            },
            "extraction": {
                "format": "zip",
                "files": 1,
                "total_bytes": 64,
                "skipped": 0,
                "skipped_sample": [],
            },
            "sources": [],
            "packages": [],
        }
    ).encode("utf-8")


class _FakeSandbox:
    def __init__(self, stdout: bytes) -> None:
        self._stdout = stdout

    def run(self, analyzer: str, artifact_id: UUID) -> SandboxResult:
        del artifact_id
        if analyzer == "trivy":
            return SandboxResult(exit_code=0, stdout=_CLEAN_CONFIG)
        if analyzer == "osv-scanner":
            return SandboxResult(exit_code=0, stdout=_clean_deps())
        if analyzer == "opengrep":
            return SandboxResult(exit_code=0, stdout=_CLEAN_SAST)
        return SandboxResult(exit_code=0, stdout=self._stdout)


class _RecordingEvents:
    def __init__(self) -> None:
        self.events: list[DomainEvent] = []

    def publish(self, event: DomainEvent) -> None:
        self.events.append(event)


def _contract_v1(raw_key: str, *, path: str, line: int) -> bytes:
    preview = f"{raw_key[:4]}…{raw_key[-4:]}"
    sha = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    return json.dumps(
        {
            "version": 1,
            "status": "ok",
            "extraction": {
                "format": "zip",
                "files": 1,
                "total_bytes": 64,
                "skipped": 0,
                "skipped_sample": [],
            },
            "findings": [
                {
                    "rule": "aws-access-token",
                    "path": path,
                    "line": line,
                    "preview": preview,
                    "sha256": sha,
                }
            ],
        }
    ).encode("utf-8")


def _gate(stdout: bytes) -> ScopeGuard:
    return ScopeGuard(
        dns=StubDns(),  # type: ignore[arg-type]
        http=StubHttp(),  # type: ignore[arg-type]
        ownership=UnverifiedOwnership(),
        sandbox=_FakeSandbox(stdout),
        secret_hasher=HmacSecretHasher(b"k" * 32),
    )


def _setup_org_and_user(session: Session) -> tuple[UUID, UUID]:
    org = Org(name="acme", slug="acme")
    session.add(org)
    session.flush()
    user = User(email="alice@example.com", password_hash="not-used")
    session.add(user)
    session.commit()
    return org.id, user.id


def _run_full_scan(
    session: Session,
    store: FakeArtifactStore,
    org_id: UUID,
    stdout: bytes,
) -> repos.AssetUpload:
    upload = repos.upload_repo_archive(
        session,
        store,
        POLICY,
        FakeQueue(session),
        org_id=org_id,
        filename="repo.zip",
        source=io.BytesIO(ZIP),
        actor_id=None,
    )
    all_jobs = session.scalars(select(Job).where(Job.scan_id == upload.scan_id)).all()
    analysis_jobs = [row for row in all_jobs if row.stage == "analysis"]
    jobs_by_stage = {row.stage: row for row in all_jobs if row.stage != "analysis"}
    events = _RecordingEvents()
    for job in analysis_jobs:
        code_scans.run_code_scan(
            session,
            org_id,
            job.id,
            store=store,
            policy=POLICY,
            registry=registry,
            gate=_gate(stdout),
            events=events,
            retry_allowed=True,
        )
    scan_diff.diff_scan(session, org_id, jobs_by_stage["diff"].id, events)
    jobs.mark_job_completed(session, org_id, jobs_by_stage["diff"].id)
    scans.finalize_scan(session, FakeQueue(session), org_id, jobs_by_stage["finalize"].id, events)
    return upload


def test_fake_aws_key_never_leaks_to_evidence_logs_jobs_csv_or_ai_payload(
    db_session: Session,
) -> None:
    raw_key = _runtime_aws_key()
    unkeyed_sha = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    org_id, _user_id = _setup_org_and_user(db_session)
    store = FakeArtifactStore()

    with structlog.testing.capture_logs() as logs:
        upload = _run_full_scan(
            db_session, store, org_id, _contract_v1(raw_key, path="src/config.py", line=12)
        )

    assert db_session.get_one(Scan, upload.scan_id).status == ScanStatus.COMPLETED
    finding = db_session.scalars(select(Finding).where(Finding.asset_id == upload.asset_id)).one()
    assert finding.rule_id == "code.secrets.aws_access_key"
    assert finding.location.startswith("secret:")

    evidences = db_session.scalars(select(Evidence).where(Evidence.finding_id == finding.id)).all()
    evidence_dump = json.dumps([ev.data for ev in evidences], ensure_ascii=False)
    job_errors = " ".join(
        row.error or ""
        for row in db_session.scalars(select(Job).where(Job.scan_id == upload.scan_id)).all()
    )
    log_dump = json.dumps(logs, ensure_ascii=False)
    csv_dump = export_module.findings_csv(
        finding_views.export_findings(db_session, org_id, FindingFilter())
    )
    triage_batches = triage.assets_to_triage(
        db_session, org_id, upload.scan_id, model="claude-sonnet-4-6", include_info=True
    )
    summary_input = summary.build_summary_input(db_session, org_id, upload.scan_id)

    for sink in (evidence_dump, job_errors, log_dump, csv_dump):
        assert raw_key not in sink
        assert unkeyed_sha not in sink
    assert evidences[0].data["preview"] == f"{raw_key[:4]}…{raw_key[-4:]}"
    assert triage_batches == [upload.asset_id]
    for snippets_on in (False, True):
        planned = triage.build_asset_batch(
            db_session,
            org_id,
            upload.scan_id,
            upload.asset_id,
            model="claude-sonnet-4-6",
            include_info=True,
            code_snippets=snippets_on,
        )
        assert planned is not None
        ai_payload = "\n".join(m.content for m in prepare_triage(planned.batch).messages)
        assert raw_key not in ai_payload
        assert unkeyed_sha not in ai_payload
        assert "secret_hash" not in ai_payload
    assert summary_input.findings == ()


def _sast_with_secrets(snippet: str) -> bytes:
    return json.dumps(
        {
            "version": 1,
            "status": "ok",
            "engine": "opengrep",
            "engine_version": "2.0.0",
            "extraction": {
                "format": "zip",
                "files": 1,
                "total_bytes": 64,
                "skipped": 0,
                "skipped_sample": [],
            },
            "skipped_files": {"vendored": 0, "minified": 0, "generated": 0, "large": 0},
            "findings": [
                {
                    "rule": "code.sast.sql_injection",
                    "engine_rule": "python-sql-injection",
                    "language": "python",
                    "confidence": "high",
                    "path": "src/app/routes.py",
                    "start_line": 10,
                    "end_line": 14,
                    "message": "SQL query built from user input",
                    "snippet": snippet,
                    "snippet_truncated": False,
                }
            ],
            "findings_truncated": False,
            "capped_rules": [],
        }
    ).encode("utf-8")


def _code_reply_for(count: int) -> str:
    return json.dumps(
        {
            "findings": [
                {
                    "ref": f"F{i}",
                    "adjusted_severity": "high",
                    "confidence": "high",
                    "false_positive_likelihood": "low",
                    "priority": "P1",
                    "rationale": "Issue confirmed from evidence.",
                    "exploitability": "Exposed.",
                    "remediation_steps": ["Rotate and fix."],
                    "likely_test_or_example": False,
                    "reachability": "In request handler.",
                    "dev_dependency_only": None,
                    "fix_suggestion": "Use env vars and parameterized SQL.",
                }
                for i in range(1, count + 1)
            ]
        }
    )


def test_fixture_secrets_never_reach_fake_provider_with_snippets_on_or_off(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Acceptance criterion of #99: runtime-generated secrets never reach the fake provider."""
    aws_key = _runtime_aws_key()
    ghp_token = "ghp_" + secrets.token_hex(18)
    generic_secret = secrets.token_urlsafe(30) + "7q"
    unkeyed_sha = hashlib.sha256(aws_key.encode("utf-8")).hexdigest()
    all_secrets = (aws_key, ghp_token, generic_secret)

    raw_snippet = "\n".join(
        (
            f'key = "{aws_key}"',
            f'hdr = "Bearer {ghp_token}"',
            f'token = call("{generic_secret}")',
            'cur.execute(f"SELECT * FROM users WHERE id = {user_id}")',
        )
    )
    org_id, _user_id = _setup_org_and_user(db_session)
    store = FakeArtifactStore()
    sast_stdout = _sast_with_secrets(raw_snippet)
    sandbox = _FakeSandbox(_contract_v1(aws_key, path="config/prod.py", line=12))

    class _MixedSandbox:
        def run(self, analyzer: str, artifact_id: UUID) -> SandboxResult:
            if analyzer == "opengrep":
                return SandboxResult(exit_code=0, stdout=sast_stdout)
            return sandbox.run(analyzer, artifact_id)

    sandbox_with_sast = _MixedSandbox()

    upload = repos.upload_repo_archive(
        db_session,
        store,
        POLICY,
        FakeQueue(db_session),
        org_id=org_id,
        filename="repo.zip",
        source=io.BytesIO(ZIP),
        actor_id=None,
    )
    all_jobs = db_session.scalars(select(Job).where(Job.scan_id == upload.scan_id)).all()
    analysis_jobs = [row for row in all_jobs if row.stage == "analysis"]
    jobs_by_stage = {row.stage: row for row in all_jobs if row.stage != "analysis"}
    events = _RecordingEvents()
    gate = ScopeGuard(
        dns=StubDns(),  # type: ignore[arg-type]
        http=StubHttp(),  # type: ignore[arg-type]
        ownership=UnverifiedOwnership(),
        sandbox=sandbox_with_sast,
        secret_hasher=HmacSecretHasher(b"k" * 32),
    )
    for job in analysis_jobs:
        code_scans.run_code_scan(
            db_session,
            org_id,
            job.id,
            store=store,
            policy=POLICY,
            registry=registry,
            gate=gate,
            events=events,
            retry_allowed=True,
        )
    scan_diff.diff_scan(db_session, org_id, jobs_by_stage["diff"].id, events)
    jobs.mark_job_completed(db_session, org_id, jobs_by_stage["diff"].id)
    scans.finalize_scan(
        db_session, FakeQueue(db_session), org_id, jobs_by_stage["finalize"].id, events
    )
    repo_findings = db_session.scalars(
        select(Finding).where(Finding.asset_id == upload.asset_id)
    ).all()
    assert len(repo_findings) == 2

    # Also test defense in depth: if a stored SAST evidence row held unmasked secrets directly,
    # ai/redaction.py still strips them before FakeLLMProvider sees anything.
    sast_finding = next(f for f in repo_findings if f.rule_id == "code.sast.sql_injection")
    sast_evidence = db_session.scalars(
        select(Evidence).where(Evidence.finding_id == sast_finding.id)
    ).one()
    sast_evidence.data = {**sast_evidence.data, "snippet": raw_snippet}
    db_session.commit()

    app_settings = make_settings(
        env="test",
        secret_key=SecretStr("test-secret-key"),
        llm_api_key=SecretStr("instance-key"),
        llm_model="claude-sonnet-4-6",
        llm_monthly_instance_token_budget=500_000,
    )

    org_cfg = OrgSettings(org_id=org_id, ai_enabled=True, ai_code_snippets=False)
    db_session.add(org_cfg)
    db_session.commit()

    for snippets_on in (False, True):
        org_cfg.ai_code_snippets = snippets_on
        db_session.commit()

        batch_job = jobs.record_job(
            db_session,
            org_id=org_id,
            scan_id=upload.scan_id,
            stage="triage_batch",
            asset_id=upload.asset_id,
        )
        db_session.commit()
        provider = FakeLLMProvider(_code_reply_for(2))
        monkeypatch.setattr(triage, "build_provider", lambda _cfg, p=provider: p)

        triage.run_triage_batch(db_session, org_id, batch_job.id, app_settings, retry_allowed=False)

        assert len(provider.calls) == 1
        sent = "\n".join(msg.content for msg in provider.calls[0].messages)
        assert unkeyed_sha not in sent
        assert "secret_hash" not in sent
        for secret in all_secrets:
            assert secret not in sent
            for offset in range(len(secret) - 7):
                assert secret[offset : offset + 8] not in sent
        if snippets_on:
            assert "cur.execute" in sent
        else:
            assert "cur.execute" not in sent


def test_same_secret_across_line_shift_and_rename_dedupes_and_stays_suppressed(
    db_session: Session,
) -> None:
    raw_key = _runtime_aws_key()
    org_id, user_id = _setup_org_and_user(db_session)
    store = FakeArtifactStore()

    first = _run_full_scan(
        db_session, store, org_id, _contract_v1(raw_key, path="src/old_name.py", line=10)
    )
    finding = db_session.scalars(select(Finding).where(Finding.asset_id == first.asset_id)).one()
    findings_service.change_finding_status(
        db_session,
        org_id,
        finding.id,
        FindingStatus.ACCEPTED_RISK,
        actor_id=user_id,
        comment="rotated in progress",
    )

    second = _run_full_scan(
        db_session,
        store,
        org_id,
        _contract_v1(raw_key, path="tests/fixtures/moved_name.py", line=88),
    )
    assert second.asset_id == first.asset_id

    all_findings = db_session.scalars(
        select(Finding).where(Finding.asset_id == first.asset_id)
    ).all()
    assert len(all_findings) == 1
    assert all_findings[0].id == finding.id
    assert all_findings[0].status == FindingStatus.ACCEPTED_RISK


def test_task_route_registers_analysis_code_scan_on_analysis_queue() -> None:
    app.loader.import_default_modules()
    assert "analysis.code_scan" in app.tasks
    assert queue_for("analysis.code_scan") == "analysis"

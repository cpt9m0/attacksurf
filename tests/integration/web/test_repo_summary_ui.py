"""Repository AI risk summary in the web UI and JSON API (#100, ADR 0042)."""

from datetime import UTC, datetime
from uuid import UUID

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy.orm import Session

from attacksurf.ai.schemas import StoredKeyRisk, StoredRepoSummary, StoredSecretRotation
from attacksurf.domain.assets import AssetSource, AssetType
from attacksurf.domain.findings import Severity
from attacksurf.domain.llm import ProviderKind
from attacksurf.domain.scans import ScanStatus, ScanTrigger
from attacksurf.infra.db.models import Asset, Finding, Scan
from attacksurf.services.assets import record_asset
from tests.integration.factories import make_finding
from tests.integration.web.test_findings_ui import _org_id, _signup

XSS = "<script>alert('repo-summary-xss')</script>"
NOW = datetime(2026, 12, 11, 20, 0, tzinfo=UTC)


@pytest.fixture
def alice(db_app: Flask) -> FlaskClient:
    return _signup(db_app, "alice-repo@example.com")


@pytest.fixture
def org_id(alice: FlaskClient, db_session: Session) -> UUID:
    return _org_id(db_session, "alice-repo@example.com")


def _repo_with_scan(
    session: Session, org_id: UUID, *, value: str = "github.com/acme/api"
) -> tuple[Asset, Scan, Finding]:
    repo = record_asset(session, org_id, AssetType.REPO, value, source=AssetSource.USER)
    finding = make_finding(
        session,
        org_id,
        repo.id,
        rule_id="code.secrets.aws_access_key",
        title="AWS access key in config/prod.py",
        severity=Severity.CRITICAL,
        location="config/prod.py:9",
    )
    scan = Scan(
        org_id=org_id,
        root_asset_id=repo.id,
        profile="code",
        status=ScanStatus.COMPLETED,
        triggered_by=ScanTrigger.USER,
        started_at=NOW,
        finished_at=NOW,
    )
    session.add(scan)
    session.commit()
    return repo, scan, finding


def test_repository_detail_and_api_show_repo_risk_summary_and_autoescape_xss(
    alice: FlaskClient, db_app: Flask, db_session: Session, org_id: UUID
) -> None:
    repo, scan, finding = _repo_with_scan(db_session, org_id)
    stored = StoredRepoSummary(
        headline=f"AWS credential exposed {XSS}",
        overview="Python Flask API with Dockerfile.",
        exposed_surfaces="Dockerfile exposes port 8000 via gunicorn.",
        top_risks=[StoredKeyRisk(finding_id=finding.id, why=f"High risk {XSS}")],
        secrets_to_rotate=[
            StoredSecretRotation(
                finding_id=finding.id,
                target="AWS key in config/prod.py",
                urgency="Rotate now.",
            )
        ],
        changes="Initial scan.",
        next_actions=[f"Rotate key {XSS}"],
        prompt_version="repo_summary/v1",
        provider=ProviderKind.ANTHROPIC,
        model="claude-sonnet-4-5",
        generated_at=NOW,
    )
    scan.ai_summary = stored.model_dump(mode="json")
    db_session.commit()

    page = alice.get(f"/repositories/{repo.id}")
    assert page.status_code == 200
    body = page.get_data(as_text=True)
    assert "AI risk summary" in body
    assert "What this repository is" in body
    assert "Exposed surfaces" in body
    assert "Secrets to rotate first" in body
    assert f"/findings/{finding.id}" in body
    assert "config/prod.py:9" in body
    assert XSS not in body
    assert "&lt;script&gt;alert" in body

    frag = alice.get(f"/scans/{scan.id}/summary", headers={"HX-Request": "true"})
    assert frag.status_code == 200
    assert "AI risk summary" in frag.get_data(as_text=True)

    api_res = alice.get(f"/api/v1/repositories/{repo.id}")
    assert api_res.status_code == 200
    api_json = api_res.get_json()
    assert api_json["ai_summary"]["kind"] == "repo"
    assert api_json["ai_summary"]["secrets_to_rotate"][0]["finding_id"] == str(finding.id)

    # Tenant isolation: another org gets 404 on UI, scan summary fragment, and API.
    bob = _signup(db_app, "bob-repo@example.com")
    assert bob.get(f"/repositories/{repo.id}").status_code == 404
    assert bob.get(f"/scans/{scan.id}/summary").status_code == 404
    assert bob.get(f"/api/v1/repositories/{repo.id}").status_code == 404

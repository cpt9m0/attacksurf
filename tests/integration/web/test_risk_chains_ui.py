"""Dashboard UI, HTMX polling/refresh, API v1, XSS escaping, and isolation tests (#111)."""

from datetime import UTC, datetime
from uuid import UUID

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy.orm import Session

from attacksurf.ai.risk_chains import ORG_RISK_CHAINS_PROMPT_VERSION, prepare_org_risk_chains
from attacksurf.ai.schemas import (
    StoredCrossModuleRiskChain,
    StoredOrgExposureSummary,
    TriagePriority,
)
from attacksurf.domain.assets import AssetSource, AssetType, RelationKind
from attacksurf.domain.findings import FindingStatus, Severity
from attacksurf.domain.llm import ProviderKind
from attacksurf.domain.scans import JobStatus
from attacksurf.infra.db.models import Finding, Job, OrgExposureSummary
from attacksurf.services import jobs, risk_chains, summary_views
from attacksurf.services.assets import record_asset, record_relation
from tests.integration.factories import make_finding
from tests.integration.web.test_findings_ui import _org_id, _signup

HTMX = {"HX-Request": "true"}
XSS = "<script>alert('chain-xss')</script>"
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)


@pytest.fixture
def alice(db_app: Flask) -> FlaskClient:
    return _signup(db_app, "alice-chains@example.com")


@pytest.fixture
def bob(db_app: Flask) -> FlaskClient:
    return _signup(db_app, "bob-chains@example.com")


def _seed_chain(
    session: Session,
    org_id: UUID,
    *,
    headline: str = "Leaked repo key reaches KEV endpoint.",
    title: str = "Repo secret to KEV API",
) -> tuple[Finding, Finding, OrgExposureSummary]:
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
    record_relation(session, org_id, repo.id, sub.id, RelationKind.REFERENCES)
    record_relation(session, org_id, sub.id, url.id, RelationKind.SERVES)
    f1 = make_finding(
        session,
        org_id,
        repo.id,
        rule_id="code.secrets.generic_api_key",
        title="Leaked API key",
        severity=Severity.HIGH,
    )
    f2 = make_finding(
        session,
        org_id,
        url.id,
        rule_id="web.components.known_vulnerable",
        title="Jenkins KEV CVE",
        severity=Severity.CRITICAL,
    )
    session.flush()
    chain_input = risk_chains.build_org_risk_chains_input(session, org_id)
    digest = prepare_org_risk_chains(chain_input).graph_digest
    stored = StoredOrgExposureSummary(
        headline=headline,
        summary="Cross-module risk connects repo and web.",
        risk_chains=[
            StoredCrossModuleRiskChain(
                title=title,
                severity=Severity.CRITICAL,
                priority=TriagePriority.P1,
                finding_ids=[f1.id, f2.id],
                asset_ids=[repo.id, sub.id, url.id],
                modules=["code", "web"],
                why="Exposed key grants access to KEV endpoint.",
                remediation="Rotate key and upgrade Jenkins.",
            )
        ],
        next_actions=["Rotate the key."],
        graph_digest=digest,
        prompt_version=ORG_RISK_CHAINS_PROMPT_VERSION,
        provider=ProviderKind.ANTHROPIC,
        model="muse-spark-1.3",
        generated_at=NOW,
    )
    row = OrgExposureSummary(
        org_id=org_id,
        graph_digest=digest,
        summary=stored.model_dump(mode="json"),
    )
    session.add(row)
    session.commit()
    return f1, f2, row


def test_dashboard_renders_org_exposure_summary_escapes_xss_and_isolates_orgs(
    alice: FlaskClient, bob: FlaskClient, db_session: Session
) -> None:
    alice_org = _org_id(db_session, "alice-chains@example.com")
    _seed_chain(db_session, alice_org, headline=XSS, title=XSS)

    html = alice.get("/dashboard").get_data(as_text=True)
    assert "Organization AI exposure summary" in html
    assert "Cross-module risk chains" in html
    assert "github.com/acme/api-client" in html
    assert "api.acme.example" in html
    assert "https://api.acme.example/" in html
    assert XSS not in html
    assert "&lt;script&gt;alert" in html

    # Bob's org must not see Alice's summary or chains.
    bob_html = bob.get("/dashboard").get_data(as_text=True)
    assert "Organization AI exposure summary" not in bob_html
    bob_api = bob.get("/api/v1/exposure-summary")
    assert bob_api.status_code == 200
    assert bob_api.get_json()["risk_chains"] == []


def test_fixed_finding_immediately_drops_chain_from_dashboard_and_api(
    alice: FlaskClient, db_session: Session
) -> None:
    alice_org = _org_id(db_session, "alice-chains@example.com")
    f1, _f2, _row = _seed_chain(db_session, alice_org)
    fixed_id = str(f1.id)

    f1.status = FindingStatus.FIXED
    f1.fixed_at = NOW
    db_session.commit()

    resp = alice.get("/api/v1/exposure-summary")
    api_data = resp.get_json()
    assert api_data["risk_chains"] == []
    assert api_data["summary"] is not None
    assert "risk_chains" not in api_data["summary"]
    assert fixed_id not in resp.get_data(as_text=True)
    view = summary_views.get_org_exposure_summary(db_session, alice_org)
    assert view.summary is not None
    assert view.summary.risk_chains == []
    html = alice.get("/dashboard/exposure-summary", headers=HTMX).get_data(as_text=True)
    assert "No compounding cross-module risk chains" in html


def test_exposure_summary_polling_and_api_refresh(
    alice: FlaskClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    alice_org = _org_id(db_session, "alice-chains@example.com")
    _seed_chain(db_session, alice_org)
    job = jobs.record_job(
        db_session, org_id=alice_org, scan_id=None, stage=risk_chains.ORG_RISK_CHAINS_STAGE
    )
    job.status = JobStatus.RUNNING
    db_session.commit()

    poll_html = alice.get("/dashboard/exposure-summary", headers=HTMX).get_data(as_text=True)
    assert 'aria-busy="true"' in poll_html
    assert 'hx-trigger="every 2s"' in poll_html
    assert "Analyzing…" in poll_html

    job.status = JobStatus.COMPLETED
    db_session.commit()

    captured: list[tuple[UUID, bool]] = []

    def fake_queue(_session: Session, _queue: object, org_id: UUID, *, force: bool = False) -> Job:
        captured.append((org_id, force))
        return job

    monkeypatch.setattr(risk_chains, "queue_org_risk_chains", fake_queue)
    # Grab CSRF token from rendered dashboard page.
    dash_html = alice.get("/dashboard").get_data(as_text=True)
    marker = 'name="csrf_token" value="'
    start = dash_html.index(marker) + len(marker)
    token = dash_html[start : dash_html.index('"', start)]

    resp = alice.post("/api/v1/exposure-summary/refresh", headers={"X-CSRFToken": token})
    assert resp.status_code == 202
    assert resp.get_json()["job_id"] == str(job.id)
    assert captured == [(alice_org, True)]

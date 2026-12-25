"""Binary AI risk summary in the web UI and JSON API (#110, ADR 0047)."""

from datetime import UTC, datetime
from uuid import UUID

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy.orm import Session

from attacksurf.ai.schemas import BinaryCapabilities, StoredBinarySummary, StoredKeyRisk
from attacksurf.domain.assets import AssetSource, AssetType
from attacksurf.domain.findings import Severity
from attacksurf.domain.llm import ProviderKind
from attacksurf.domain.scans import JobStatus, ScanStatus, ScanTrigger
from attacksurf.infra.db.models import Asset, Finding, Job, Scan
from attacksurf.services.assets import record_asset
from tests.integration.factories import make_finding
from tests.integration.web.test_findings_ui import _org_id, _signup

XSS = "<script>alert('binary-summary-xss')</script>"
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)


@pytest.fixture
def alice(db_app: Flask) -> FlaskClient:
    return _signup(db_app, "alice-bin-summary@example.com")


@pytest.fixture
def org_id(alice: FlaskClient, db_session: Session) -> UUID:
    return _org_id(db_session, "alice-bin-summary@example.com")


def _binary_with_scan(
    session: Session, org_id: UUID, *, digest_char: str = "a"
) -> tuple[Asset, Scan, Finding]:
    binary = record_asset(
        session,
        org_id,
        AssetType.BINARY,
        f"sha256:{digest_char * 64}",
        source=AssetSource.USER,
    )
    binary.details = {
        "upload": {"filename": "acme-payments.apk", "format_hint": "zip"},
        "binary": {"format": "apk", "slices": []},
        "android": {"package": "com.acme.payments", "version_name": "2.0.0"},
    }
    finding = make_finding(
        session,
        org_id,
        binary.id,
        rule_id="binary.android.cleartext_traffic",
        title="Cleartext HTTP allowed",
        severity=Severity.HIGH,
        location="AndroidManifest.xml",
    )
    scan = Scan(
        org_id=org_id,
        root_asset_id=binary.id,
        profile="binary_static",
        status=ScanStatus.COMPLETED,
        triggered_by=ScanTrigger.USER,
        started_at=NOW,
        finished_at=NOW,
    )
    session.add(scan)
    session.commit()
    return binary, scan, finding


def test_binary_detail_fragment_and_api_show_summary_and_autoescape_xss(
    alice: FlaskClient, db_app: Flask, db_session: Session, org_id: UUID
) -> None:
    binary, scan, finding = _binary_with_scan(db_session, org_id)
    stored = StoredBinarySummary(
        headline=f"Cleartext APK {XSS}",
        overview="Android APK (com.acme.payments 2.0.0).",
        capabilities=BinaryCapabilities(
            network=f"Uses OkHttp {XSS}",
            crypto="Bundles OpenSSL.",
            ipc="",
            permissions="Requests CAMERA.",
        ),
        privacy_sdks="Embeds Firebase Analytics.",
        top_risks=[StoredKeyRisk(finding_id=finding.id, why=f"High risk {XSS}")],
        changes="Added CAMERA permission since 1.0.0.",
        next_actions=[f"Disable cleartext {XSS}"],
        prompt_version="binary_summary/v1",
        provider=ProviderKind.ANTHROPIC,
        model="claude-sonnet-4-5",
        generated_at=NOW,
    )
    scan.ai_summary = stored.model_dump(mode="json")
    db_session.commit()

    page = alice.get(f"/binaries/{binary.id}")
    assert page.status_code == 200
    body = page.get_data(as_text=True)
    assert "AI risk summary" in body
    assert "What this binary is" in body
    assert "Capabilities" in body
    assert "Network" in body
    assert "Crypto" in body
    assert "IPC &amp; exported surfaces" not in body  # empty capability is omitted
    assert "Permissions" in body
    assert "Privacy-relevant SDKs" in body
    assert "Changes since previous version" in body
    assert f"/findings/{finding.id}" in body
    assert XSS not in body
    assert "&lt;script&gt;alert" in body

    frag = alice.get(f"/scans/{scan.id}/summary", headers={"HX-Request": "true"})
    assert frag.status_code == 200
    assert "AI risk summary" in frag.get_data(as_text=True)

    api_res = alice.get(f"/api/v1/binaries/{binary.id}")
    assert api_res.status_code == 200
    api_json = api_res.get_json()
    assert api_json["ai_summary"]["kind"] == "binary"
    assert api_json["ai_summary"]["top_risks"][0]["finding_id"] == str(finding.id)

    bob = _signup(db_app, "bob-bin-summary@example.com")
    assert bob.get(f"/binaries/{binary.id}").status_code == 404
    assert bob.get(f"/scans/{scan.id}/summary").status_code == 404
    assert bob.get(f"/api/v1/binaries/{binary.id}").status_code == 404


def test_binary_summary_polls_while_queued_with_risk_summary_label(
    alice: FlaskClient, db_session: Session, org_id: UUID
) -> None:
    binary, scan, _ = _binary_with_scan(db_session, org_id, digest_char="b")
    db_session.add(
        Job(
            org_id=org_id,
            scan_id=scan.id,
            stage="summary",
            status=JobStatus.QUEUED,
        )
    )
    db_session.commit()

    page = alice.get(f"/binaries/{binary.id}")
    assert page.status_code == 200
    body = page.get_data(as_text=True)
    assert "AI risk summary" in body
    assert "Queued…" in body
    assert f'hx-get="/scans/{scan.id}/summary"' in body

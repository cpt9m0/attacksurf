"""Binaries UI and JSON API v1 (#108) against real Postgres and an encrypted store."""

import io
import re
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from attacksurf.domain.artifacts import ArtifactKind
from attacksurf.domain.assets import AssetSource, AssetType
from attacksurf.domain.findings import Severity
from attacksurf.domain.scans import ScanStatus, ScanTrigger
from attacksurf.infra.db.models import Artifact, Asset, Membership, Org, Scan, User
from attacksurf.services.assets import record_asset
from tests.binary_fixtures import CORPUS
from tests.fakes import FakeQueue
from tests.integration.factories import make_finding
from tests.integration.web.conftest import CSRF, HTMX, signup

APK = CORPUS["app.apk"]
IPA = CORPUS["app.ipa"]
ELF = CORPUS["elf64-le"]
INLINE_CODE = (
    re.compile(r"<script(?![^>]*\ssrc=)[^>]*>"),
    re.compile(r"<[^>]*\son[a-z]+\s*="),
    re.compile(r"<[^>]*\sstyle\s*="),
)
T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def _csrf(client: FlaskClient, path: str = "/assets") -> str:
    match = CSRF.search(client.get(path).get_data(as_text=True))
    assert match
    return match.group(1)


def _org_of(session: Session, email: str) -> Org:
    user = session.scalars(select(User).where(User.email == email)).one()
    membership = session.scalars(select(Membership).where(Membership.user_id == user.id)).one()
    return session.get_one(Org, membership.org_id)


def _upload_binary(client: FlaskClient, data: bytes = APK, filename: str = "acme.apk") -> UUID:
    resp = client.post(
        "/assets/upload-binary",
        data={"binary": (io.BytesIO(data), filename), "csrf_token": _csrf(client, "/assets")},
        content_type="multipart/form-data",
        headers=HTMX,
    )
    assert resp.status_code == 200
    return UUID(resp.headers["HX-Redirect"].removeprefix("/assets/"))


def _finish_scan(session: Session, asset_id: UUID) -> Scan:
    scan = session.scalars(select(Scan).where(Scan.root_asset_id == asset_id)).one()
    scan.status = ScanStatus.COMPLETED
    scan.started_at = scan.started_at or T0
    scan.finished_at = T0
    session.commit()
    return scan


def test_list_page_empty_and_populated(upload_app: Flask, db_session: Session) -> None:
    client = signup(upload_app, "alice@example.com")
    empty_html = client.get("/binaries").get_data(as_text=True)
    assert "No binaries yet" in empty_html
    assert 'class="btn btn-primary" href="/assets"' in empty_html

    binary_id = _upload_binary(client, filename="acme-wallet.apk")
    asset = db_session.get_one(Asset, binary_id)
    asset.details = {
        **asset.details,
        "binary": {"format": "apk", "slices": []},
        "android": {"package": "com.acme.wallet", "version_name": "2.1.0", "version_code": "21"},
    }
    db_session.commit()

    html = client.get("/binaries").get_data(as_text=True)
    assert "<h1>Binaries</h1>" in html
    assert 'href="/binaries" aria-current="page"' in html
    assert "com.acme.wallet" in html
    assert "Android APK" in html
    assert "2.1.0 (21)" in html
    assert f'href="/binaries/{binary_id}"' in html


def test_detail_page_renders_escaped_metadata_matrix_and_no_inline_code(
    upload_app: Flask, db_session: Session
) -> None:
    client = signup(upload_app, "alice@example.com")
    binary_id = _upload_binary(client, filename="<script>alert(1)</script>.apk")
    org = _org_of(db_session, "alice@example.com")
    asset = db_session.get_one(Asset, binary_id)
    upload_meta = asset.details.get("upload", {}) if isinstance(asset.details, dict) else {}
    asset.details = {
        **asset.details,
        # Simulate a raw hostile filename in DB to verify Jinja autoescaping on the detail page.
        "upload": {**upload_meta, "filename": "<script>alert(1)</script>.apk"},
        "binary": {
            "format": "apk",
            "slices": [
                {
                    "index": 0,
                    "format": "elf",
                    "abi": "arm64-v8a",
                    "path": "lib/arm64-v8a/libnative.so",
                    "arch": "arm64",
                    "bitness": 64,
                    "file_type": "shared_library",
                    "stripped": True,
                    "libraries": ["libc.so"],
                    "hardening": {"nx": True, "relro": "partial", "stack_canary": False},
                }
            ],
        },
        "android": {
            "package": "com.acme.<img src=x onerror=alert(1)>",
            "version_name": "1.0",
            "version_code": "1",
            "min_sdk": 23,
            "target_sdk": 34,
            "effective_target_sdk": 34,
            "debuggable": True,
            "permissions": ["android.permission.CAMERA"],
            "dangerous_permissions": ["android.permission.CAMERA"],
            "signing": {"signed": True, "schemes": ["v1"], "certificates": []},
        },
        "static_references": {
            "info_only": ["https://external.example.net/<svg onload=alert(1)>"],
            "truncated": False,
        },
    }
    make_finding(
        db_session,
        org.id,
        asset.id,
        rule_id="binary.android.debuggable",
        severity=Severity.HIGH,
        title="Android APK has android:debuggable enabled",
    )
    db_session.commit()
    _finish_scan(db_session, binary_id)

    response = client.get(f"/binaries/{binary_id}")
    html = response.get_data(as_text=True)

    assert response.status_code == 200
    assert "Hardening matrix" in html
    assert "lib/arm64-v8a/libnative.so" in html
    assert "Partial" in html
    assert "android.permission.CAMERA" in html
    assert "Android APK has android:debuggable enabled" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;.apk" in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "<img src=x" not in html
    assert "&lt;svg onload=alert(1)&gt;" in html
    assert "<svg onload=" not in html
    for pattern in INLINE_CODE:
        assert not pattern.search(html), pattern.pattern

    asset_html = client.get(f"/assets/{binary_id}").get_data(as_text=True)
    assert f'href="/binaries/{binary_id}"' in asset_html
    assert "Open binary view" in asset_html


def test_upload_new_version_and_rescan_routes(
    upload_app: Flask, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("attacksurf.web.api.v1.get_task_queue", lambda: FakeQueue(db_session))
    client = signup(upload_app, "alice@example.com")
    v1_id = _upload_binary(client, data=APK, filename="app-v1.apk")
    _finish_scan(db_session, v1_id)

    # Same digest rejected on new-version route with 422.
    same_resp = client.post(
        f"/binaries/{v1_id}/versions",
        data={
            "binary": (io.BytesIO(APK), "app-v1.apk"),
            "csrf_token": _csrf(client, f"/binaries/{v1_id}"),
        },
        content_type="multipart/form-data",
        headers=HTMX,
    )
    assert same_resp.status_code == 422
    assert "same SHA-256" in same_resp.get_data(as_text=True)

    # Different bytes create a linked version and navigate to /binaries/<v2_id>.
    v2_resp = client.post(
        f"/binaries/{v1_id}/versions",
        data={
            "binary": (io.BytesIO(ELF), "app-v2.bin"),
            "csrf_token": _csrf(client, f"/binaries/{v1_id}"),
        },
        content_type="multipart/form-data",
        headers=HTMX,
    )
    assert v2_resp.status_code == 200
    assert v2_resp.headers["HX-Redirect"].startswith("/binaries/")
    v2_id = UUID(v2_resp.headers["HX-Redirect"].removeprefix("/binaries/"))
    assert v2_id != v1_id

    v2_html = client.get(f"/binaries/{v2_id}").get_data(as_text=True)
    assert "App versions &amp; upload new version" in v2_html
    assert f'href="/binaries/{v1_id}"' in v2_html

    # Rescan v1 via UI and API.
    rescan_ui = client.post(
        f"/binaries/{v1_id}/rescan",
        data={"csrf_token": _csrf(client, f"/binaries/{v1_id}")},
    )
    assert rescan_ui.status_code == 303
    assert rescan_ui.headers["Location"].startswith("/scans/")

    # API conflict while active.
    api_conflict = client.post(
        f"/api/v1/binaries/{v1_id}/rescan",
        headers={"X-CSRFToken": _csrf(client, f"/binaries/{v1_id}")},
    )
    assert api_conflict.status_code == 409
    assert "scan_id" in api_conflict.get_json()

    # Complete and rescan via JSON API v1.
    for scan in db_session.scalars(select(Scan).where(Scan.root_asset_id == v1_id)).all():
        scan.status = ScanStatus.COMPLETED
    db_session.commit()
    api_rescan = client.post(
        f"/api/v1/binaries/{v1_id}/rescan",
        headers={"X-CSRFToken": _csrf(client, f"/binaries/{v1_id}")},
    )
    assert api_rescan.status_code == 201
    assert api_rescan.headers["Location"].startswith("/api/v1/scans/")


def test_binaries_json_api_and_tenant_isolation(upload_app: Flask, db_session: Session) -> None:
    alice = signup(upload_app, "alice@example.com")
    bob = signup(upload_app, "bob@other.example")
    org_a = _org_of(db_session, "alice@example.com")
    asset = record_asset(
        db_session, org_a.id, AssetType.BINARY, f"sha256:{'f' * 64}", source=AssetSource.USER
    )
    asset.details = {"upload": {"filename": "secret-app.ipa", "format_hint": "zip"}}
    db_session.add(
        Artifact(
            org_id=org_a.id,
            asset_id=asset.id,
            kind=ArtifactKind.BINARY,
            sha256="f" * 64,
            size_bytes=512,
            storage_key=f"{org_a.id}/{uuid4()}",
            key_envelope=b"\x01" + b"e" * 60,
            delete_after=T0 + timedelta(days=1),
        )
    )
    db_session.add(
        Scan(
            org_id=org_a.id,
            root_asset_id=asset.id,
            profile="binary_static",
            status=ScanStatus.COMPLETED,
            triggered_by=ScanTrigger.USER,
            started_at=T0,
            finished_at=T0,
        )
    )
    db_session.commit()

    assert alice.get("/api/v1/binaries").get_json()["total"] == 1
    detail = alice.get(f"/api/v1/binaries/{asset.id}")
    assert detail.status_code == 200
    assert detail.get_json()["binary"]["id"] == str(asset.id)

    assert bob.get("/api/v1/binaries").get_json()["total"] == 0
    assert bob.get(f"/api/v1/binaries/{asset.id}").status_code == 404
    assert bob.get(f"/binaries/{asset.id}").status_code == 404
    bob_csrf = _csrf(bob, "/assets")
    assert (
        bob.post(f"/binaries/{asset.id}/rescan", data={"csrf_token": bob_csrf}).status_code == 404
    )
    assert (
        bob.post(
            f"/binaries/{asset.id}/versions",
            data={"binary": (io.BytesIO(IPA), "x.ipa"), "csrf_token": bob_csrf},
            content_type="multipart/form-data",
        ).status_code
        == 404
    )
    assert (
        bob.post(
            f"/api/v1/binaries/{asset.id}/rescan",
            headers={"X-CSRFToken": bob_csrf},
        ).status_code
        == 404
    )


def test_elf_signing_nsc_cleartext_and_copyable_hashes(
    upload_app: Flask, db_session: Session
) -> None:
    client = signup(upload_app, "alice@example.com")
    elf_id = _upload_binary(client, data=ELF, filename="service.elf")
    elf_asset = db_session.get_one(Asset, elf_id)
    elf_asset.details = {
        **elf_asset.details,
        "binary": {
            "format": "elf",
            "slices": [
                {
                    "index": 0,
                    "format": "elf",
                    "arch": "x86_64",
                    "bitness": 64,
                    "file_type": "executable",
                    "stripped": False,
                    "libraries": [],
                    "signed": False,
                    "hardening": {"pie": True, "nx": True, "relro": "full"},
                }
            ],
        },
    }
    db_session.commit()

    elf_html = client.get(f"/binaries/{elf_id}").get_data(as_text=True)
    assert "Not applicable (ELF)" in elf_html
    assert "Unsigned" not in elf_html
    assert elf_html.count('x-data="copyField"') == 3
    for pattern in INLINE_CODE:
        assert not pattern.search(elf_html), pattern.pattern

    apk_id = _upload_binary(client, data=APK, filename="nsc.apk")
    apk_asset = db_session.get_one(Asset, apk_id)
    apk_asset.details = {
        **apk_asset.details,
        "binary": {"format": "apk", "slices": []},
        "android": {
            "package": "com.acme.nsc",
            "effective_target_sdk": 27,
            "uses_cleartext_traffic": False,
            "debuggable": False,
            "network_security_config": {
                "parsed": True,
                "base_cleartext_permitted": None,
                "base_trusts_user_cas": False,
                "cleartext_domains": [],
            },
            "signing": {"signed": True, "schemes": ["v1"], "certificates": []},
        },
    }
    db_session.commit()

    apk_html = client.get(f"/binaries/{apk_id}").get_data(as_text=True)
    assert "Permitted (NSC default, API &lt; 28)" in apk_html
    assert "pill-warn" in apk_html
    assert "Signed (v1 JAR only)" in apk_html
    assert "Not trusted" in apk_html
    assert apk_html.count('x-data="copyField"') == 3
    for pattern in INLINE_CODE:
        assert not pattern.search(apk_html), pattern.pattern

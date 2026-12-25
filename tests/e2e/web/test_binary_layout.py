"""Browser layout and APK upload-to-detail E2E checks for the Binaries UI (#108)."""

import json
import os
import secrets
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

import pytest
from playwright.sync_api import Browser, FilePayload, Page, Route, expect
from pydantic import SecretStr
from sqlalchemy import create_engine, make_url, select, text
from sqlalchemy.orm import Session

from attacksurf.app import create_app
from attacksurf.domain.artifacts import ArtifactPolicy
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scans import ScanStatus
from attacksurf.infra.crypto import EnvelopeCipher, HmacSecretHasher
from attacksurf.infra.db.models import Job, Membership, Scan, User
from attacksurf.infra.scope_guard import ScopeGuard, UnverifiedOwnership
from attacksurf.infra.storage import LocalArtifactStore
from attacksurf.scanners.binary import android as _binary_android  # noqa: F401
from attacksurf.scanners.binary import android_sdks as _binary_android_sdks  # noqa: F401
from attacksurf.scanners.binary import ios as _binary_ios  # noqa: F401
from attacksurf.scanners.binary import native as _binary_native  # noqa: F401
from attacksurf.scanners.binary import secrets as _binary_secrets  # noqa: F401
from attacksurf.scanners.registry import registry
from attacksurf.services import binary_scans
from attacksurf.web import uploads
from tests.e2e.web.conftest import PHONE_WIDTH, Shell
from tests.e2e.web.ui_fixtures import BINARY_ID, patch_populated_ui
from tests.fakes import FakePasswordHasher, FakeQueue
from tests.helpers import make_settings
from tests.integration.conftest import run_alembic
from tests.integration.web.conftest import CSRF
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

pytestmark = [
    pytest.mark.web_e2e,
    pytest.mark.skipif(
        os.environ.get("RUN_WEB_E2E") != "1",
        reason="needs RUN_WEB_E2E=1 + `uv run playwright install chromium`",
    ),
]

WIDE_WIDTH = 1440
DETAIL_PATH = f"/binaries/{BINARY_ID}"
ORIGIN = "http://attacksurf.test"
APK_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "binary_android"


class _FakeSandbox:
    def __init__(self, responses: dict[str, SandboxResult]) -> None:
        self._responses = responses

    def run(self, analyzer: str, artifact_id: UUID) -> SandboxResult:
        return self._responses[analyzer]


class _NoopEvents:
    def publish(self, event: object) -> None:
        pass


def test_binary_list_shows_format_version_arch_and_category_chips(shell: Shell) -> None:
    with patch_populated_ui():
        page = shell("/binaries", "light", width=WIDE_WIDTH)

    row = page.locator("table.data tbody tr").filter(has_text="com.acme.payments").first
    text_body = row.inner_text()
    assert "Android APK" in text_body
    assert "2.4.0 (204)" in text_body
    assert "arm64-v8a" in text_body
    assert "Mobile platform & manifest" in text_body


def test_binary_detail_shows_hashes_hardening_matrix_android_panel_and_versions(
    shell: Shell,
) -> None:
    with patch_populated_ui():
        page = shell(DETAIL_PATH, "light", width=WIDE_WIDTH)

    main_text = page.locator("main").inner_text()
    assert "Overview & file hashes" in main_text
    assert "AI risk summary" in main_text
    assert "What this binary is" in main_text
    assert "Capabilities" in main_text
    assert "Privacy-relevant SDKs" in main_text
    assert "Changes since previous version" in main_text
    assert "SHA-256" in main_text
    assert "Hardening matrix" in main_text
    assert "lib/arm64-v8a/libpayments.so" in main_text
    assert "lib/armeabi-v7a/libcrypto.so" in main_text
    assert "Android manifest & security config" in main_text
    assert "android.permission.CAMERA" in main_text
    assert "Components & SDKs" in main_text
    assert "OpenSSL" in main_text
    assert "OkHttp" in main_text
    assert "Firebase Analytics" in main_text
    assert "Extracted endpoints & references" in main_text
    assert "App versions & upload new version" in main_text
    assert "2.3.0 (203)" in main_text


@pytest.mark.parametrize("width", [PHONE_WIDTH, WIDE_WIDTH])
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_binary_pages_do_not_overflow(shell: Shell, width: int, theme: str) -> None:
    with patch_populated_ui():
        for path in ("/binaries", DETAIL_PATH):
            page = shell(path, theme, width=width)
            scroll_width, inner_width = page.evaluate(
                "() => [document.documentElement.scrollWidth, window.innerWidth]"
            )
            assert inner_width == width
            assert scroll_width <= inner_width, f"{path} ({width}px, {theme}) overflowed"


def test_current_nav_item_binaries_is_scrolled_into_view_on_a_phone(shell: Shell) -> None:
    with patch_populated_ui():
        page = shell("/binaries", "light")

    layout = page.evaluate(
        """() => {
            const nav = document.querySelector('.sidenav');
            const current = nav.querySelector('a[aria-current]');
            const navBox = nav.getBoundingClientRect();
            const itemBox = current.getBoundingClientRect();
            return {
                label: current.textContent.trim(),
                scrolls: nav.scrollWidth > nav.clientWidth,
                visible: itemBox.left >= navBox.left - 0.5 && itemBox.right <= navBox.right + 0.5,
            };
        }"""
    )
    assert layout["scrolls"] is True
    assert layout["label"] == "Binaries"
    assert layout["visible"] is True


def test_upload_fixture_apk_analyze_and_upload_new_version_in_browser(
    browser: Browser,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Acceptance criteria (#108): upload APK, open detail, see manifest panel and findings."""
    engine = _prepare_test_engine()
    store_root = tmp_path / "store"
    run_root = tmp_path / "runs"
    run_root.mkdir()
    cipher = EnvelopeCipher(secrets.token_bytes(32), purpose=b"artifact")
    store = LocalArtifactStore(store_root, run_root, cipher)
    policy = ArtifactPolicy(
        max_bytes=4 * 1024 * 1024, org_quota_bytes=16 * 1024 * 1024, retention_hours=24
    )

    with engine.connect() as conn:
        tx = conn.begin()
        session = Session(bind=conn, join_transaction_mode="create_savepoint")
        try:
            app = create_app(
                make_settings(
                    env="test",
                    secret_key=SecretStr("test-secret-key"),
                    artifact_max_bytes=policy.max_bytes,
                    artifact_org_quota_bytes=policy.org_quota_bytes,
                    artifact_retention_hours=policy.retention_hours,
                    artifact_store_root=str(store_root),
                )
            )
            app.extensions["db_session_factory"] = lambda: session
            app.extensions["password_hasher"] = FakePasswordHasher()
            monkeypatch.setattr(uploads, "get_artifact_store", lambda: store)
            monkeypatch.setattr("attacksurf.web.ui.get_task_queue", lambda: FakeQueue(session))
            client = app.test_client()

            page = browser.new_page(viewport={"width": WIDE_WIDTH, "height": 900})
            page.route("**/*", _make_client_router(client))

            asset_id = _signup_and_upload_apk(client, page)
            _run_recorded_apk_scan(session, store, policy, asset_id)

            # Follow "Open binary view" and verify manifest panel + hardening matrix + findings.
            page.get_by_role("link", name="Open binary view").click()
            page.wait_for_url(f"{ORIGIN}/binaries/{asset_id}")
            expect(page.locator("#binary-android-title")).to_be_visible()
            expect(page.get_by_text("com.acme.vuln").first).to_be_visible()
            expect(
                page.get_by_role("rowheader").get_by_text("lib/arm64-v8a/libapp.so")
            ).to_be_visible()
            expect(page.get_by_text("Android APK has android:debuggable enabled")).to_be_visible()

            # Upload a second APK version from the binary detail page and verify version history.
            apk_v2 = APK_FIXTURES / "apk_hardened.apk"
            page.locator("#upload-binary-version input[type='file']").set_input_files(
                _apk_file_payload(apk_v2)
            )
            page.locator("#upload-binary-version button[type='submit']").click()
            page.wait_for_url(
                lambda dest: (
                    dest.startswith(f"{ORIGIN}/binaries/")
                    and dest != f"{ORIGIN}/binaries/{asset_id}"
                )
            )
            expect(page.get_by_text("2 builds")).to_be_visible()
            expect(page.locator(f"a[href='/binaries/{asset_id}']")).to_be_visible()
            page.close()
        finally:
            session.close()
            tx.rollback()
    engine.dispose()


def _prepare_test_engine():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        if os.environ.get("CI"):
            pytest.fail("TEST_DATABASE_URL must be set in CI")
        pytest.skip("TEST_DATABASE_URL not set")
    database = make_url(url).database or ""
    if not database.endswith("_test"):
        pytest.fail(f"TEST_DATABASE_URL must point at a *_test database, got {database!r}")

    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    run_alembic(engine, "upgrade", "head")
    return engine


def _signup_and_upload_apk(client: object, page: Page) -> UUID:
    # Sign up on the Flask test client directly because Playwright's route.fulfill() does not
    # intercept 302 redirects on synthetic origins (http://attacksurf.test).
    signup_html = client.get("/signup").get_data(as_text=True)  # type: ignore[attr-defined]
    match = CSRF.search(signup_html)
    assert match
    resp = client.post(  # type: ignore[attr-defined]
        "/signup",
        data={
            "email": "mobile@acme.example",
            "password": "correct horse battery",
            "org_name": "Acme Mobile",
            "csrf_token": match.group(1),
        },
    )
    assert resp.status_code == 302

    page.goto(f"{ORIGIN}/assets")
    page.get_by_role("tab", name="Upload a binary or mobile app").click()
    apk_path = APK_FIXTURES / "apk_vulnerable.apk"
    page.locator("#upload-binary input[type='file']").set_input_files(_apk_file_payload(apk_path))
    page.locator("#upload-binary button[type='submit']").click()
    page.wait_for_url(f"{ORIGIN}/assets/*")
    return UUID(urlsplit(page.url).path.removeprefix("/assets/"))


def _apk_file_payload(path: Path) -> FilePayload:
    # Playwright's route.fulfill() relay drops file-backed multipart bytes from CDP postData;
    # passing an in-memory buffer preserves the full APK bytes on intercepted requests.
    return {
        "name": path.name,
        "mimeType": "application/vnd.android.package-archive",
        "buffer": path.read_bytes(),
    }


def _make_client_router(client: object):
    def dispatch(route: Route) -> None:
        if not route.request.url.startswith(f"{ORIGIN}/"):
            route.abort()
            return
        req = route.request
        parsed = urlsplit(req.url)
        headers = {
            k: v
            for k, v in req.headers.items()
            if k.lower() in {"content-type", "hx-request", "x-csrftoken"}
        }
        resp = client.open(  # type: ignore[attr-defined]
            parsed.path,
            query_string=parsed.query,
            method=req.method,
            headers=headers,
            data=req.post_data_buffer,
        )
        route.fulfill(
            status=resp.status_code,
            headers=dict(resp.headers),
            body=resp.get_data(),
        )

    return dispatch


def _run_recorded_apk_scan(
    session: Session,
    store: LocalArtifactStore,
    policy: ArtifactPolicy,
    asset_id: UUID,
) -> None:
    user = session.scalars(select(User).where(User.email == "mobile@acme.example")).one()
    org_id = session.scalars(select(Membership.org_id).where(Membership.user_id == user.id)).one()
    scan = session.scalars(select(Scan).where(Scan.root_asset_id == asset_id)).one()
    sandbox = _FakeSandbox(_apk_sandbox_responses())
    gate = ScopeGuard(
        dns=StubDns(),  # type: ignore[arg-type]
        http=StubHttp(),  # type: ignore[arg-type]
        ownership=UnverifiedOwnership(),
        sandbox=sandbox,
        secret_hasher=HmacSecretHasher(b"s" * 32),
    )
    for job in session.scalars(
        select(Job).where(Job.scan_id == scan.id, Job.stage == "analysis")
    ).all():
        binary_scans.run_binary_scan(
            session,
            org_id,
            job.id,
            store=store,
            policy=policy,
            registry=registry,
            gate=gate,
            events=_NoopEvents(),
            retry_allowed=False,
        )
    scan.status = ScanStatus.COMPLETED
    session.commit()


def _apk_sandbox_responses() -> dict[str, SandboxResult]:
    def ok(payload: dict[str, object]) -> SandboxResult:
        return SandboxResult(
            exit_code=0,
            stdout=json.dumps(payload).encode(),
            timed_out=False,
            output_exceeded=False,
        )

    return {
        "binary-native": ok(
            {
                "version": 1,
                "status": "ok",
                "format": "apk",
                "slices": [
                    {
                        "index": 0,
                        "format": "elf",
                        "abi": "arm64-v8a",
                        "path": "lib/arm64-v8a/libapp.so",
                        "arch": "arm64",
                        "bitness": 64,
                        "endianness": "little",
                        "file_type": "shared_library",
                        "stripped": True,
                        "libraries": ["libc.so"],
                        "signed": False,
                        "hardening": {
                            "nx": True,
                            "relro": "partial",
                            "stack_canary": False,
                            "fortify": False,
                        },
                    }
                ],
                "components": [],
            }
        ),
        "binary-secrets": ok(
            {
                "version": 1,
                "status": "ok",
                "format": "apk",
                "extraction": {
                    "sources_scanned": 2,
                    "strings_bytes": 1024,
                    "truncated": False,
                },
                "findings": [],
                "references": [],
            }
        ),
        "binary-android": ok(
            {
                "version": 1,
                "status": "ok",
                "format": "apk",
                "android": {
                    "package": "com.acme.vuln",
                    "version_name": "1.0.0",
                    "version_code": "1",
                    "min_sdk": 21,
                    "target_sdk": 27,
                    "effective_target_sdk": 27,
                    "permissions": ["android.permission.CAMERA"],
                    "dangerous_permissions": ["android.permission.CAMERA"],
                    "debuggable": True,
                    "allow_backup": True,
                    "signing": {
                        "signed": True,
                        "schemes": ["v1"],
                        "certificates": [],
                    },
                },
            }
        ),
        "binary-android-sdks": ok(
            {
                "version": 1,
                "status": "ok",
                "format": "apk",
                "android_sdks": {
                    "osv_snapshot": {
                        "snapshot_id": datetime.now(UTC).strftime("%Y-%m-%d"),
                        "synced_at": datetime.now(UTC).isoformat(),
                        "sha256": "0" * 64,
                    },
                    "build_metadata": {},
                    "sdks": [],
                    "vulnerable_packages": [],
                },
            }
        ),
        "binary-ios": ok({"version": 1, "status": "ok", "format": "apk", "ios": None}),
    }

"""End-to-end HTTP + Postgres tests for GitHub App connect, repo picker, API, and webhooks (#90)."""

import hashlib
import hmac
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier
from typing import Any
from urllib.parse import parse_qs, urlsplit
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask
from flask.testing import FlaskClient
from pydantic import SecretStr
from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session
from werkzeug.test import TestResponse

import attacksurf.web.auth as auth_module
import attacksurf.web.github as github_web
from attacksurf.domain.accounts import Role
from attacksurf.domain.assets import AssetSource, AssetType
from attacksurf.domain.github_app import STATE_TTL_SECONDS, InstallationStatus
from attacksurf.domain.net import HttpBody
from attacksurf.domain.scans import ScanStatus, ScanTrigger
from attacksurf.infra.db.models import (
    Asset,
    GitHubInstallation,
    GitHubPendingRescan,
    GitHubWebhookDelivery,
    Job,
    Membership,
    Org,
    Scan,
    User,
)
from attacksurf.infra.db.tenancy import scoped
from attacksurf.infra.github_app import HttpGitHubAppClient
from attacksurf.services import github_webhooks
from attacksurf.web import webhooks
from tests.fakes import FakeQueue
from tests.helpers import make_settings

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "github_app"
_CSRF = re.compile(r'name="csrf_token" value="([^"]+)"')
_INLINE_CODE = (
    re.compile(r"<script(?![^>]*\ssrc=)[^>]*>"),
    re.compile(r"\son[a-z]+\s*="),
    re.compile(r"\sstyle\s*="),
)
WEBHOOK_SECRET = "test-github-webhook-signing-secret"


class _RecordedGitHubHttp:
    """Fixture-backed GitHub API transport; zero live network."""

    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], HttpBody] = {
            ("GET", "https://api.github.com/app"): HttpBody(
                200, (FIXTURES / "app.json").read_bytes()
            ),
            ("POST", "https://github.com/login/oauth/access_token"): HttpBody(
                200, (FIXTURES / "oauth_token.json").read_bytes()
            ),
            (
                "GET",
                "https://api.github.com/user/installations?per_page=100&page=1",
            ): HttpBody(200, (FIXTURES / "user_installations.json").read_bytes()),
            ("GET", "https://api.github.com/user/memberships/orgs/acme-corp"): HttpBody(
                200, (FIXTURES / "org_membership_admin.json").read_bytes()
            ),
            ("GET", "https://api.github.com/app/installations/424242"): HttpBody(
                200, (FIXTURES / "installation.json").read_bytes()
            ),
            ("POST", "https://api.github.com/app/installations/424242/access_tokens"): HttpBody(
                201, (FIXTURES / "access_token.json").read_bytes()
            ),
            (
                "GET",
                "https://api.github.com/installation/repositories?per_page=100&page=1",
            ): HttpBody(200, (FIXTURES / "repositories_page1.json").read_bytes()),
        }

    def get(self, url: str, *, limit: int, headers: object = None) -> HttpBody:
        del limit, headers
        return self.routes[("GET", url)]

    def post(self, url: str, *, limit: int, body: bytes = b"", headers: object = None) -> HttpBody:
        del limit, body, headers
        return self.routes[("POST", url)]

    def close(self) -> None:
        pass


@pytest.fixture(scope="module")
def test_rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _csrf(client: FlaskClient, path: str = "/settings") -> str:
    match = _CSRF.search(client.get(path).get_data(as_text=True))
    assert match
    return match.group(1)


def _signup(app: Flask, email: str) -> FlaskClient:
    client = app.test_client()
    response = client.post(
        "/signup",
        data={
            "email": email,
            "password": "correct horse battery",
            "org_name": email.split("@", maxsplit=1)[0],
            "csrf_token": _csrf(client, "/signup"),
        },
    )
    assert response.status_code == 302, response.get_data(as_text=True)
    return client


def _org_id(session: Session, email: str) -> UUID:
    user = session.scalars(select(User).where(User.email == email)).one()
    return session.scalars(select(Membership.org_id).where(Membership.user_id == user.id)).one()


def _sign_webhook(payload: bytes, secret: str = WEBHOOK_SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


@pytest.fixture
def configured_app(db_app: Flask, test_rsa_pem: str, monkeypatch: pytest.MonkeyPatch) -> Flask:
    gh_settings = make_settings(
        env="test",
        secret_key=SecretStr("test-secret-key"),
        github_app_id="987654",
        github_app_private_key=SecretStr(test_rsa_pem),
        github_app_client_id="Iv1.testclientid",
        github_app_client_secret=SecretStr("test-github-client-secret"),
        github_webhook_secret=SecretStr(WEBHOOK_SECRET),
    )
    db_app.extensions["auth_settings"] = gh_settings
    monkeypatch.setattr(auth_module, "get_settings", lambda: gh_settings)
    monkeypatch.setattr(
        github_web,
        "get_github_app_client",
        lambda: HttpGitHubAppClient(
            app_id="987654",
            private_key_pem=SecretStr(test_rsa_pem),
            http=_RecordedGitHubHttp(),
            client_id="Iv1.testclientid",
            client_secret=SecretStr("test-github-client-secret"),
        ),
    )
    return db_app


def _connect_installation(client: FlaskClient) -> str:
    """Run POST /settings/github/connect + GET /settings/github/callback, return repo-picker URL."""
    connect = client.post("/settings/github/connect", data={"csrf_token": _csrf(client)})
    assert connect.status_code == 302
    location = connect.headers["Location"]
    parsed = urlsplit(location)
    assert parsed.scheme == "https"
    assert parsed.netloc == "github.com"
    assert parsed.path == "/apps/attacksurf-dev/installations/new"
    state = parse_qs(parsed.query)["state"][0]

    callback = client.get(
        f"/settings/github/callback?installation_id=424242&setup_action=install&state={state}&code=valid-oauth-code"
    )
    assert callback.status_code == 303
    return callback.headers["Location"]


def test_connect_callback_repo_picker_and_import_flow_with_strict_csp(
    configured_app: Flask, db_session: Session
) -> None:
    alice = _signup(configured_app, "alice@example.com")

    settings_html = alice.get("/settings").get_data(as_text=True)
    assert "Connect GitHub" in settings_html
    assert not any(pattern.search(settings_html) for pattern in _INLINE_CODE)

    # HTMX connect returns HX-Redirect to stay within CSP `form-action 'self'`.
    htmx_connect = alice.post(
        "/settings/github/connect",
        data={"csrf_token": _csrf(alice)},
        headers={"HX-Request": "true"},
    )
    assert htmx_connect.status_code == 200
    assert htmx_connect.headers["HX-Redirect"].startswith(
        "https://github.com/apps/attacksurf-dev/installations/new?state="
    )

    repos_url = _connect_installation(alice)
    picker = alice.get(repos_url)
    assert picker.status_code == 200
    picker_html = picker.get_data(as_text=True)
    assert "acme-corp/payments-api" in picker_html
    assert "acme-corp/marketing-site" in picker_html
    assert 'x-data="repoPicker"' in picker_html
    assert not any(pattern.search(picker_html) for pattern in _INLINE_CODE)

    imported = alice.post(
        repos_url,
        data={
            "csrf_token": _csrf(alice, repos_url),
            "repositories": ["acme-corp/payments-api"],
        },
    )
    assert imported.status_code == 303
    assert imported.headers["Location"] == "/assets?type=repo"

    org_id = _org_id(db_session, "alice@example.com")
    assets = db_session.scalars(scoped(Asset, org_id).where(Asset.type == AssetType.REPO)).all()
    assert [a.value for a in assets] == ["github.com/acme-corp/payments-api"]
    assert assets[0].details["github"]["verified_by_installation"] is True


def test_forged_missing_expired_and_replayed_callback_state_are_rejected(
    configured_app: Flask, db_session: Session
) -> None:
    alice = _signup(configured_app, "alice@example.com")

    # Missing state without starting connect -> 400.
    assert alice.get("/settings/github/callback?installation_id=424242").status_code == 400

    # Forged state -> 400 and no installation created.
    connect = alice.post("/settings/github/connect", data={"csrf_token": _csrf(alice)})
    valid_state = parse_qs(urlsplit(connect.headers["Location"]).query)["state"][0]
    forged = alice.get(
        "/settings/github/callback?installation_id=424242&setup_action=install&state="
        + "X" * len(valid_state)
    )
    assert forged.status_code == 400
    assert db_session.scalars(select(GitHubInstallation)).all() == []

    # Replaying the original valid state after the failed attempt is also rejected (popped once).
    replayed = alice.get(
        f"/settings/github/callback?installation_id=424242&setup_action=install&state={valid_state}"
    )
    assert replayed.status_code == 400

    # Expired state -> 400.
    connect2 = alice.post("/settings/github/connect", data={"csrf_token": _csrf(alice)})
    state2 = parse_qs(urlsplit(connect2.headers["Location"]).query)["state"][0]
    with alice.session_transaction() as sess:
        sess["github_install_state"] = {
            **sess["github_install_state"],
            "issued_at": int(time.time()) - STATE_TTL_SECONDS - 10,
        }
    expired = alice.get(
        f"/settings/github/callback?installation_id=424242&setup_action=install&state={state2}&code=valid-oauth-code"
    )
    assert expired.status_code == 400
    assert db_session.scalars(select(GitHubInstallation)).all() == []

    # Missing OAuth code even with valid state -> 400 and no installation created.
    connect3 = alice.post("/settings/github/connect", data={"csrf_token": _csrf(alice)})
    state3 = parse_qs(urlsplit(connect3.headers["Location"]).query)["state"][0]
    missing_code = alice.get(
        f"/settings/github/callback?installation_id=424242&setup_action=install&state={state3}"
    )
    assert missing_code.status_code == 400
    assert db_session.scalars(select(GitHubInstallation)).all() == []

    # Valid state + OAuth code, but installation_id is NOT in caller's /user/installations -> 403.
    connect4 = alice.post("/settings/github/connect", data={"csrf_token": _csrf(alice)})
    state4 = parse_qs(urlsplit(connect4.headers["Location"]).query)["state"][0]
    unauthorized = alice.get(
        f"/settings/github/callback?installation_id=999999&setup_action=install&state={state4}&code=valid-oauth-code"
    )
    assert unauthorized.status_code == 403
    assert db_session.scalars(select(GitHubInstallation)).all() == []


def test_collaborator_without_org_admin_role_cannot_bind_unlinked_installation(
    configured_app: Flask,
    db_session: Session,
    test_rsa_pem: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    http = _RecordedGitHubHttp()
    # Caller has /user/installations access via a single repo, but is only a non-admin member.
    http.routes[("GET", "https://api.github.com/user/memberships/orgs/acme-corp")] = HttpBody(
        200,
        b'{"state":"active","role":"member","organization":{"login":"acme-corp","id":1001}}',
    )
    monkeypatch.setattr(
        github_web,
        "get_github_app_client",
        lambda: HttpGitHubAppClient(
            app_id="987654",
            private_key_pem=SecretStr(test_rsa_pem),
            http=http,
            client_id="Iv1.testclientid",
            client_secret=SecretStr("test-github-client-secret"),
        ),
    )

    mallory = _signup(configured_app, "mallory@example.com")
    connect = mallory.post("/settings/github/connect", data={"csrf_token": _csrf(mallory)})
    state = parse_qs(urlsplit(connect.headers["Location"]).query)["state"][0]

    res = mallory.get(
        f"/settings/github/callback?installation_id=424242&setup_action=install&state={state}&code=valid-oauth-code"
    )
    assert res.status_code == 403
    assert db_session.scalars(select(GitHubInstallation)).all() == []


def test_tenant_isolation_across_every_github_endpoint(
    configured_app: Flask, db_session: Session
) -> None:
    alice = _signup(configured_app, "alice@example.com")
    bob = _signup(configured_app, "bob@example.com")

    repos_url = _connect_installation(alice)
    alice_org = _org_id(db_session, "alice@example.com")
    inst = db_session.scalars(scoped(GitHubInstallation, alice_org)).one()

    # Org B's settings page and API list do not reveal org A's installation.
    assert "acme-corp" not in bob.get("/settings").get_data(as_text=True)
    bob_api_list = bob.get("/api/v1/github/installations")
    assert bob_api_list.status_code == 200
    assert bob_api_list.get_json() == {"items": []}

    alice_api_list = alice.get("/api/v1/github/installations")
    assert alice_api_list.status_code == 200
    assert len(alice_api_list.get_json()["items"]) == 1

    # Org B cannot view, import from, or disconnect org A's installation via UI or API.
    bob_csrf = _csrf(bob)
    assert bob.get(repos_url).status_code == 404
    assert (
        bob.post(
            repos_url,
            data={"csrf_token": bob_csrf, "repositories": ["acme-corp/payments-api"]},
        ).status_code
        == 404
    )
    assert (
        bob.post(
            f"/settings/github/installations/{inst.id}/disconnect",
            data={"csrf_token": bob_csrf},
        ).status_code
        == 404
    )
    assert bob.get(f"/api/v1/github/installations/{inst.id}/repositories").status_code == 404
    assert (
        bob.post(
            f"/api/v1/github/installations/{inst.id}/repositories",
            json={"repositories": ["acme-corp/payments-api"]},
            headers={"X-CSRFToken": bob_csrf},
        ).status_code
        == 404
    )
    assert (
        bob.post(
            f"/api/v1/github/installations/{inst.id}/disconnect",
            headers={"X-CSRFToken": bob_csrf},
        ).status_code
        == 404
    )

    # Org B cannot hijack org A's installation_id through its own connect/callback flow -> 409.
    bob_connect = bob.post("/settings/github/connect", data={"csrf_token": bob_csrf})
    bob_state = parse_qs(urlsplit(bob_connect.headers["Location"]).query)["state"][0]
    hijack = bob.get(
        f"/settings/github/callback?installation_id=424242&setup_action=install&state={bob_state}&code=valid-oauth-code"
    )
    assert hijack.status_code == 409


def test_non_admin_cannot_connect_import_or_disconnect_and_csrf_is_enforced(
    configured_app: Flask, db_session: Session
) -> None:
    alice = _signup(configured_app, "alice@example.com")
    repos_url = _connect_installation(alice)
    alice_org = _org_id(db_session, "alice@example.com")
    inst = db_session.scalars(scoped(GitHubInstallation, alice_org)).one()

    # CSRF required on all POSTs.
    assert alice.post("/settings/github/connect").status_code == 400
    assert (
        alice.post(repos_url, data={"repositories": ["acme-corp/payments-api"]}).status_code == 400
    )
    assert alice.post(f"/settings/github/installations/{inst.id}/disconnect").status_code == 400

    # Downgrade Alice to MEMBER -> read-only view on /settings, 403 on all admin actions.
    user = db_session.scalars(select(User).where(User.email == "alice@example.com")).one()
    membership = db_session.scalars(select(Membership).where(Membership.user_id == user.id)).one()
    membership.role = Role.MEMBER
    db_session.commit()

    csrf = _csrf(alice)
    html = alice.get("/settings").get_data(as_text=True)
    assert "acme-corp" in html
    assert "Connect GitHub" not in html
    assert "Only organization administrators" in html

    assert alice.post("/settings/github/connect", data={"csrf_token": csrf}).status_code == 403
    assert alice.get("/settings/github/callback?installation_id=424242&state=x").status_code == 403
    assert alice.get(repos_url).status_code == 403
    assert alice.post(repos_url, data={"csrf_token": csrf}).status_code == 403
    assert (
        alice.post(
            f"/settings/github/installations/{inst.id}/disconnect", data={"csrf_token": csrf}
        ).status_code
        == 403
    )
    assert alice.get(f"/api/v1/github/installations/{inst.id}/repositories").status_code == 403
    assert (
        alice.post(
            f"/api/v1/github/installations/{inst.id}/repositories",
            json={"repositories": ["acme-corp/payments-api"]},
            headers={"X-CSRFToken": csrf},
        ).status_code
        == 403
    )
    assert (
        alice.post(
            f"/api/v1/github/installations/{inst.id}/disconnect",
            headers={"X-CSRFToken": csrf},
        ).status_code
        == 403
    )


def test_api_endpoints_list_import_and_disconnect_for_owning_admin(
    configured_app: Flask, db_session: Session
) -> None:
    alice = _signup(configured_app, "alice@example.com")
    _connect_installation(alice)
    alice_org = _org_id(db_session, "alice@example.com")
    inst = db_session.scalars(scoped(GitHubInstallation, alice_org)).one()
    csrf = _csrf(alice)

    list_res = alice.get(f"/api/v1/github/installations/{inst.id}/repositories")
    assert list_res.status_code == 200
    names = [item["full_name"] for item in list_res.get_json()["items"]]
    assert names == ["acme-corp/marketing-site", "acme-corp/payments-api"]

    import_res = alice.post(
        f"/api/v1/github/installations/{inst.id}/repositories",
        json={"repositories": ["acme-corp/payments-api"]},
        headers={"X-CSRFToken": csrf},
    )
    assert import_res.status_code == 200
    assert import_res.get_json()["imported"] == ["github.com/acme-corp/payments-api"]

    disc_res = alice.post(
        f"/api/v1/github/installations/{inst.id}/disconnect",
        headers={"X-CSRFToken": csrf},
    )
    assert disc_res.status_code == 200
    assert disc_res.get_json()["status"] == "uninstalled"


def test_webhook_verifies_hmac_signature_and_handles_installation_deleted(
    configured_app: Flask, db_session: Session
) -> None:
    alice = _signup(configured_app, "alice@example.com")
    _connect_installation(alice)
    alice_org = _org_id(db_session, "alice@example.com")
    inst_id = db_session.scalars(scoped(GitHubInstallation, alice_org)).one().id

    payload = (FIXTURES / "webhook_installation_deleted.json").read_bytes()
    anon = configured_app.test_client()

    # Missing or invalid signature -> 401 and installation remains active.
    assert (
        anon.post(
            "/webhooks/github",
            data=payload,
            headers={"Content-Type": "application/json", "X-GitHub-Event": "installation"},
        ).status_code
        == 401
    )
    assert (
        anon.post(
            "/webhooks/github",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Event": "installation",
                "X-Hub-Signature-256": _sign_webhook(payload, secret="wrong-secret"),
            },
        ).status_code
        == 401
    )
    db_session.expire_all()
    assert db_session.get_one(GitHubInstallation, inst_id).status is InstallationStatus.ACTIVE

    # Valid HMAC-SHA256 signature marks installation uninstalled.
    ok = anon.post(
        "/webhooks/github",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "installation",
            "X-Hub-Signature-256": _sign_webhook(payload),
            "X-GitHub-Delivery": "f2393318-da24-4ad9-a9f0-fd39d5167f7f",
        },
    )
    assert ok.status_code == 200
    assert ok.get_json() == {
        "ok": True,
        "event": "installation",
        "action": "deleted",
        "handled": True,
    }
    db_session.expire_all()
    reloaded = db_session.get_one(GitHubInstallation, inst_id)
    assert reloaded.status is InstallationStatus.UNINSTALLED
    assert reloaded.uninstalled_at is not None


def test_webhook_fails_closed_when_secret_unconfigured(
    db_app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    unconfigured = make_settings(env="test", secret_key=SecretStr("test-secret-key"))
    monkeypatch.setattr(auth_module, "get_settings", lambda: unconfigured)
    res = db_app.test_client().post(
        "/webhooks/github",
        data=b"{}",
        headers={"Content-Type": "application/json", "X-GitHub-Event": "ping"},
    )
    assert res.status_code == 503


@pytest.fixture
def linked_repo(configured_app: Flask, db_session: Session) -> tuple[UUID, UUID]:
    admin = _signup(configured_app, "repo-admin@example.com")
    _connect_installation(admin)
    org_id = _org_id(db_session, "repo-admin@example.com")
    inst = db_session.scalars(scoped(GitHubInstallation, org_id)).one()
    asset = Asset(
        org_id=org_id,
        type=AssetType.REPO,
        value="github.com/acme-corp/payments-api",
        source=AssetSource.USER,
        first_seen=datetime.now(UTC),
        last_seen=datetime.now(UTC),
        details={
            "github": {
                "installation_id": 424242,
                "installation_db_id": str(inst.id),
                "repo_id": 50001,
                "full_name": "acme-corp/payments-api",
                "verified_by_installation": True,
            }
        },
    )
    db_session.add(asset)
    db_session.commit()
    return asset.org_id, asset.id


def _send_event(
    app: Flask,
    body: dict[str, Any],
    *,
    event: str = "push",
    delivery: str | None = None,
    secret: str = WEBHOOK_SECRET,
) -> TestResponse:
    payload = json.dumps(body).encode()
    return app.test_client().post(
        "/webhooks/github",
        data=payload,
        headers={
            "X-GitHub-Event": event,
            "X-GitHub-Delivery": str(uuid4()) if delivery is None else delivery,
            "X-Hub-Signature-256": _sign_webhook(payload, secret=secret),
        },
    )


def _push_body() -> dict[str, Any]:
    return json.loads((FIXTURES / "webhook_push.json").read_bytes())


def test_push_burst_and_inflight_push_each_produce_one_scan(
    configured_app: Flask,
    db_session: Session,
    linked_repo: tuple[UUID, UUID],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = datetime.now(UTC)

    class Clock:
        @staticmethod
        def now(_tz: object) -> datetime:
            return now

    monkeypatch.setattr(webhooks, "datetime", Clock)
    queue = FakeQueue(db_session)
    org_id = linked_repo[0]
    first = str(uuid4())
    assert _send_event(configured_app, _push_body(), delivery=first).get_json()["handled"]
    now += timedelta(seconds=45)
    assert not _send_event(configured_app, _push_body(), delivery=first).get_json()["handled"]
    assert _send_event(configured_app, _push_body()).get_json()["handled"]

    def dispatch() -> int:
        return github_webhooks.dispatch_due_rescans(
            db_session, queue, now=now, max_starts_per_hour=10
        )

    now += timedelta(seconds=59)
    assert dispatch() == 0
    now += timedelta(seconds=1)
    assert dispatch() == 1
    scan = db_session.scalars(scoped(Scan, org_id)).one()
    assert scan.triggered_by == ScanTrigger.WEBHOOK
    assert scan.stats["repo_fetch"]["ref"] == "refs/heads/main"
    scan_id = scan.id

    assert _send_event(configured_app, _push_body()).get_json()["handled"]
    now += timedelta(minutes=1)
    assert dispatch() == 0
    db_session.get_one(Scan, scan_id).status = ScanStatus.COMPLETED
    db_session.commit()
    assert dispatch() == 1
    assert dispatch() == 0
    assert len(queue.sent) == 2


@pytest.mark.parametrize("reason", ["signature", "delivery", "tag", "branch", "deleted", "foreign"])
def test_ineligible_push_cannot_schedule_a_scan(
    configured_app: Flask,
    db_session: Session,
    linked_repo: tuple[UUID, UUID],
    reason: str,
) -> None:
    body = _push_body()
    secret = WEBHOOK_SECRET
    delivery = None
    if reason == "signature":
        secret = "wrong"
    elif reason == "delivery":
        delivery = ""
    elif reason == "tag":
        body["ref"] = "refs/tags/main"
    elif reason == "branch":
        body["ref"] = "refs/heads/other"
    elif reason == "deleted":
        body["deleted"] = True
    else:
        foreign = Org(name="Other organization", slug="other-webhook-org")
        db_session.add(foreign)
        db_session.flush()
        db_session.add(
            GitHubInstallation(
                org_id=foreign.id,
                installation_id=999,
                account="other",
                account_type="User",
            )
        )
        db_session.commit()
        body["installation"]["id"] = 999

    response = _send_event(configured_app, body, delivery=delivery, secret=secret)

    assert response.status_code == {"signature": 401, "delivery": 400}.get(reason, 200)
    assert db_session.scalars(select(GitHubPendingRescan)).all() == []
    assert db_session.scalars(select(Job)).all() == []
    if reason in {"signature", "delivery"}:
        assert db_session.scalars(scoped(GitHubWebhookDelivery, linked_repo[0])).all() == []


def test_due_rescan_retries_same_committed_job(
    configured_app: Flask,
    db_session: Session,
    linked_repo: tuple[UUID, UUID],
) -> None:
    org_id = linked_repo[0]
    assert _send_event(configured_app, _push_body()).get_json()["handled"]
    due = datetime.now(UTC) + timedelta(minutes=2)
    queue = FakeQueue(db_session, fail=True)
    assert (
        github_webhooks.dispatch_due_rescans(db_session, queue, now=due, max_starts_per_hour=10)
        == 0
    )
    job = db_session.scalars(scoped(Job, org_id)).one()
    queue.fail = False

    assert (
        github_webhooks.dispatch_due_rescans(db_session, queue, now=due, max_starts_per_hour=10)
        == 1
    )

    assert [sent[2] for sent in queue.sent] == [job.id, job.id]
    assert len(db_session.scalars(scoped(Scan, org_id)).all()) == 1


def test_repository_removed_clears_pending_rescan(
    configured_app: Flask,
    db_session: Session,
    linked_repo: tuple[UUID, UUID],
) -> None:
    assert _send_event(configured_app, _push_body()).get_json()["handled"]
    payload = {
        "action": "removed",
        "installation": {"id": 424242},
        "repositories_removed": [{"id": 50001}],
    }

    assert _send_event(configured_app, payload, event="installation_repositories").get_json()[
        "handled"
    ]

    asset = db_session.get_one(Asset, linked_repo[1])
    assert asset.details["github"]["verified_by_installation"] is False
    assert db_session.scalars(scoped(GitHubPendingRescan, linked_repo[0])).all() == []
    assert not _send_event(configured_app, _push_body()).get_json()["handled"]


def test_concurrent_redelivery_claims_once(db_engine: Engine) -> None:
    now = datetime.now(UTC)
    with Session(db_engine) as session:
        org = Org(name="Race test", slug=f"race-{uuid4()}")
        session.add(org)
        session.flush()
        org_id = org.id
        session.add(
            GitHubInstallation(
                org_id=org_id,
                installation_id=424242,
                account="acme-corp",
                account_type="Organization",
            )
        )
        session.add(
            Asset(
                org_id=org_id,
                type=AssetType.REPO,
                value="github.com/acme-corp/payments-api",
                source=AssetSource.USER,
                first_seen=now,
                last_seen=now,
                details={
                    "github": {
                        "installation_id": 424242,
                        "repo_id": 50001,
                        "verified_by_installation": True,
                    }
                },
            )
        )
        session.commit()
    barrier = Barrier(2)
    delivery = uuid4()

    def receive() -> bool:
        with Session(db_engine) as session:
            barrier.wait(timeout=5)
            return github_webhooks.receive_event(session, "push", delivery, _push_body(), now=now)

    try:
        with ThreadPoolExecutor(2) as executor:
            first = executor.submit(receive)
            second = executor.submit(receive)
            assert sorted((first.result(timeout=10), second.result(timeout=10))) == [False, True]
        with Session(db_engine) as session:
            assert session.scalars(scoped(GitHubWebhookDelivery, org_id)).one()
            assert session.scalars(scoped(GitHubPendingRescan, org_id)).one()
    finally:
        with Session(db_engine) as session:
            session.execute(delete(Org).where(Org.id == org_id))
            session.commit()


def test_due_rescan_waits_for_code_scan_quota(
    configured_app: Flask,
    db_session: Session,
    linked_repo: tuple[UUID, UUID],
) -> None:
    org_id, asset_id = linked_repo
    db_session.add(
        Scan(
            org_id=org_id,
            root_asset_id=asset_id,
            profile="code",
            status=ScanStatus.COMPLETED,
            triggered_by=ScanTrigger.USER,
        )
    )
    db_session.commit()
    assert _send_event(configured_app, _push_body()).get_json()["handled"]
    now = datetime.now(UTC)
    queue = FakeQueue(db_session)

    assert (
        github_webhooks.dispatch_due_rescans(
            db_session,
            queue,
            now=now + timedelta(minutes=2),
            max_starts_per_hour=1,
        )
        == 0
    )
    assert (
        github_webhooks.dispatch_due_rescans(
            db_session,
            queue,
            now=now + timedelta(hours=1),
            max_starts_per_hour=1,
        )
        == 1
    )

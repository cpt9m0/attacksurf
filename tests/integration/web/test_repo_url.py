"""Integration tests for POST /assets/repo-url (#88, ADR 0017)."""

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from werkzeug.test import TestResponse

from attacksurf.domain.assets import AssetType
from attacksurf.infra.db.models import Asset, AuditLog, Job, Scan
from attacksurf.web.uploads import UPLOAD_LIMIT
from tests.fakes import FakeQueue
from tests.integration.web.conftest import CSRF, HTMX, signup


def _post(
    client: FlaskClient,
    repo_url: str,
    *,
    ref: str = "",
    csrf: bool = True,
    headers: dict[str, str] | None = None,
) -> TestResponse:
    form: dict[str, str] = {"repo_url": repo_url}
    if ref:
        form["ref"] = ref
    if csrf:
        match = CSRF.search(client.get("/assets").get_data(as_text=True))
        assert match
        form["csrf_token"] = match.group(1)
    return client.post("/assets/repo-url", data=form, headers=headers or {})


def test_assets_page_renders_add_repo_url_form(upload_app: Flask) -> None:
    html = signup(upload_app, "alice@example.com").get("/assets").get_data(as_text=True)

    assert 'id="tab-add-repo-url"' in html
    assert 'id="add-repo-url"' in html
    assert 'action="/assets/repo-url"' in html


def test_add_repo_url_queues_fetch_and_redirects(
    upload_app: Flask, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    queue = FakeQueue(db_session)
    monkeypatch.setattr("attacksurf.web.ui.get_task_queue", lambda: queue)
    client = signup(upload_app, "alice@example.com")

    resp = _post(
        client,
        "https://github.com/octocat/Hello-World.git",
        ref="refs/heads/master",
        headers=HTMX,
    )

    assert resp.status_code == 200
    assert resp.headers["HX-Redirect"].startswith("/assets/")
    asset = db_session.scalars(select(Asset).where(Asset.type == AssetType.REPO)).one()
    assert asset.value == "github.com/octocat/Hello-World"
    scan = db_session.scalars(select(Scan).where(Scan.root_asset_id == asset.id)).one()
    assert scan.stats == {"repo_fetch": {"ref": "refs/heads/master", "source": "url"}}
    job = db_session.scalars(select(Job).where(Job.scan_id == scan.id)).one()
    assert queue.sent == [("fetch.repository", asset.org_id, job.id, True)]
    assert db_session.scalars(select(AuditLog).where(AuditLog.action == "repo.url_added")).one()


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://github.com/acme/app",
        "https://alice:top-secret-pw@github.com/acme/app",
        "https://127.0.0.1/acme/app",
        "https://169.254.169.254/latest/meta-data",
        "https://evil.github.com/acme/app",
        "https://bitbucket.org/acme/app",
    ],
)
def test_add_repo_url_rejects_bad_urls_in_place_via_htmx(
    upload_app: Flask, db_session: Session, monkeypatch: pytest.MonkeyPatch, bad_url: str
) -> None:
    queue = FakeQueue(db_session)
    monkeypatch.setattr("attacksurf.web.ui.get_task_queue", lambda: queue)
    client = signup(upload_app, "alice@example.com")

    resp = _post(client, bad_url, headers=HTMX)

    assert resp.status_code == 422
    assert b'id="add-repo-url"' in resp.data
    assert queue.sent == []


def test_add_repo_url_requires_encryption_key(db_app: Flask) -> None:
    # db_app has no APP_ENCRYPTION_KEY configured -> form disabled and POST returns 503.
    client = signup(db_app, "alice@example.com")
    match = CSRF.search(client.get("/assets").get_data(as_text=True))
    assert match

    resp = client.post(
        "/assets/repo-url",
        data={"csrf_token": match.group(1), "repo_url": "https://github.com/acme/app"},
        headers=HTMX,
    )
    assert resp.status_code == 503


def test_add_repo_url_shares_upload_rate_limit(upload_app: Flask, db_session: Session) -> None:
    upload_app.extensions["task_queue"] = FakeQueue(db_session)
    client = signup(upload_app, "alice@example.com")
    match = CSRF.search(client.get("/assets").get_data(as_text=True))
    assert match
    token = match.group(1)

    limit_count = int(UPLOAD_LIMIT.split()[0])
    for _ in range(limit_count):
        r = client.post(
            "/assets/repo-url",
            data={"csrf_token": token, "repo_url": "https://github.com/acme/app"},
            headers=HTMX,
        )
        assert r.status_code == 200
    throttled = client.post(
        "/assets/repo-url",
        data={"csrf_token": token, "repo_url": "https://github.com/acme/app"},
        headers=HTMX,
    )
    assert throttled.status_code == 429
    assert b'id="add-repo-url"' in throttled.data


def test_add_repo_url_tenant_isolation(upload_app: Flask, db_session: Session) -> None:
    upload_app.extensions["task_queue"] = FakeQueue(db_session)
    client_a = signup(upload_app, "a@org-a.example")
    resp_a = _post(client_a, "https://github.com/acme/shared-repo")
    assert resp_a.status_code == 303
    asset_a_id = db_session.scalars(select(Asset.id).where(Asset.type == AssetType.REPO)).one()

    # Org B cannot see Org A's repo asset on /assets or /assets/<id>
    client_b = signup(upload_app, "b@org-b.example")
    assert client_b.get(f"/assets/{asset_a_id}").status_code == 404
    list_b = client_b.get("/assets")
    assert list_b.status_code == 200
    assert b"github.com/acme/shared-repo" not in list_b.data

    # Org B can register the same public repo URL into its own tenant cleanly
    resp_b = _post(client_b, "https://github.com/acme/shared-repo")
    assert resp_b.status_code == 303
    asset_ids = db_session.scalars(select(Asset.id).where(Asset.type == AssetType.REPO)).all()
    assert len(asset_ids) == 2
    other_id = next(aid for aid in asset_ids if aid != asset_a_id)
    assert client_a.get(f"/assets/{other_id}").status_code == 404

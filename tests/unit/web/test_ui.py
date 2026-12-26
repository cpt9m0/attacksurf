import json
import re
from pathlib import Path

import pytest
from flask import Flask, Response, flash
from flask.testing import FlaskClient

import attacksurf.web
from attacksurf.app import create_app
from attacksurf.services import asset_views, binary_views, repo_views, scan_views
from attacksurf.services import auth as auth_service
from attacksurf.services.scan_views import ScanFilter
from attacksurf.web import ui as web_ui
from attacksurf.web.rendering import render_page
from tests.helpers import make_settings

STATIC = Path(attacksurf.web.__file__).parent / "static"

PAGES = [
    ("/dashboard", "Dashboard"),
    ("/assets", "Assets"),
    ("/repositories", "Repositories"),
    ("/binaries", "Binaries"),
    ("/scans", "Scans"),
    ("/findings", "Findings"),
    ("/settings", "Settings"),
]


@pytest.fixture(autouse=True)
def _no_assets(monkeypatch: pytest.MonkeyPatch) -> None:
    # No database here: the assets page renders an empty org (DB-backed: tests/integration/web).
    empty = asset_views.AssetPage(items=(), page=1, pages=1, total=0)
    monkeypatch.setattr(asset_views, "list_assets", lambda *_args, **_kw: empty)
    monkeypatch.setattr(asset_views, "list_root_domains", lambda *_args, **_kw: ())
    monkeypatch.setattr(asset_views, "list_tags", lambda *_args, **_kw: ())
    monkeypatch.setattr(asset_views, "list_technologies", lambda *_args, **_kw: ())
    empty_repos = repo_views.RepoPage(items=(), page=1, pages=1, total=0)
    monkeypatch.setattr(repo_views, "list_repositories", lambda *_args, **_kw: empty_repos)
    empty_binaries = binary_views.BinaryPage(items=(), page=1, pages=1, total=0)
    monkeypatch.setattr(binary_views, "list_binaries", lambda *_args, **_kw: empty_binaries)


@pytest.mark.parametrize(("path", "title"), PAGES)
def test_nav_page_renders_in_shell(auth_client: FlaskClient, path: str, title: str) -> None:
    response = auth_client.get(path)
    html = response.get_data(as_text=True)

    assert response.status_code == 200
    assert f"<title>{title} · attacksurf</title>" in html
    assert 'class="shell"' in html
    assert f"<h1>{title}</h1>" in html


@pytest.mark.parametrize(("path", "title"), PAGES)
def test_current_nav_item_is_marked(auth_client: FlaskClient, path: str, title: str) -> None:
    html = auth_client.get(path).get_data(as_text=True)

    current = re.findall(r'<a href="([^"]+)" aria-current="page">', html)
    assert current == [path]


def test_nav_items_include_detail_subpages() -> None:
    by_endpoint = {item.endpoint: item.subpages for item in web_ui.NAV_ITEMS}

    assert by_endpoint["ui.assets"] == ("ui.asset_detail",)
    assert by_endpoint["ui.repositories"] == ("ui.repository_detail",)
    assert by_endpoint["ui.binaries"] == ("ui.binary_detail",)
    assert by_endpoint["ui.scans"] == ("ui.scan_detail",)
    assert by_endpoint["ui.findings"] == ("ui.finding_detail",)


def test_shell_links_to_source_code(auth_client: FlaskClient) -> None:
    # AGPL-3.0 section 13: network users must be offered the source.
    response = auth_client.get("/dashboard")

    assert b'href="https://github.com/cpt9m0/attacksurf"' in response.data


def test_htmx_request_gets_fragment_only(auth_client: FlaskClient) -> None:
    response = auth_client.get("/assets", headers={"HX-Request": "true"})
    html = response.get_data(as_text=True)

    assert "<html" not in html
    assert 'class="shell"' not in html
    assert "<title>Assets · attacksurf</title>" in html
    assert "<h1>Assets</h1>" in html


def test_boosted_htmx_request_gets_full_page(auth_client: FlaskClient) -> None:
    response = auth_client.get("/assets", headers={"HX-Request": "true", "HX-Boosted": "true"})

    assert b'class="shell"' in response.data


def test_history_restore_request_gets_full_page(auth_client: FlaskClient) -> None:
    # On a history-cache miss (Back after hx-push-url) HTMX sends HX-Request too, then swaps the
    # response into the whole <body>: a fragment there would drop the app shell.
    response = auth_client.get(
        "/assets", headers={"HX-Request": "true", "HX-History-Restore-Request": "true"}
    )

    assert b'class="shell"' in response.data


def test_pages_vary_on_htmx_headers(auth_client: FlaskClient) -> None:
    vary = auth_client.get("/dashboard").headers["Vary"]

    assert "HX-Request" in vary
    assert "HX-Boosted" in vary
    assert "HX-History-Restore-Request" in vary


def test_htmx_fragment_includes_flash_messages(app: Flask, auth_client: FlaskClient) -> None:
    @app.get("/_test/flash")
    def flashing() -> Response:
        flash("Saved", "success")
        return render_page(
            "pages/scans.html",
            result=scan_views.ScanPage(items=(), page=1, pages=1, total=0),
            flt=ScanFilter(),
            filtered=False,
            filter_args={},
            root_options=[],
            status_options=[],
            scan_root_options=[],
        )

    html = auth_client.get("/_test/flash", headers={"HX-Request": "true"}).get_data(as_text=True)

    assert 'class="shell"' not in html
    assert "<h1>Scans</h1>" in html  # the page itself, not an error page (which also flashes)
    assert 'class="flash flash-success">Saved' in html


def test_htmx_config_swaps_error_responses(auth_client: FlaskClient) -> None:
    html = auth_client.get("/dashboard").get_data(as_text=True)

    match = re.search(r"<meta name=\"htmx-config\" content='([^']+)'", html)
    assert match
    config = json.loads(match.group(1))
    assert config["includeIndicatorStyles"] is False
    assert config["allowEval"] is False
    assert {"code": "[2345]..", "swap": True} in config["responseHandling"]


def test_theme_toggle_exposes_pressed_state(auth_client: FlaskClient) -> None:
    html = auth_client.get("/dashboard").get_data(as_text=True)

    assert 'aria-label="Dark mode" aria-pressed="false" :aria-pressed="pressed"' in html


def test_app_css_uses_tokens_not_raw_colors() -> None:
    # Claude Design swaps tokens.css only; app.css must not hard-code colors.
    css = (STATIC / "css" / "app.css").read_text()

    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(", css)


@pytest.mark.parametrize("path", [p for p, _ in PAGES])
def test_pages_have_no_inline_script_or_style(auth_client: FlaskClient, path: str) -> None:
    # The CSP blocks inline code; this keeps templates from silently breaking under it.
    html = auth_client.get(path).get_data(as_text=True)

    assert not re.search(r"<script(?![^>]*\ssrc=)[^>]*>", html)
    assert not re.search(r"\son[a-z]+\s*=", html)
    assert not re.search(r"\sstyle\s*=", html)
    assert "<style" not in html


def test_shell_loads_vendored_scripts_from_own_origin(auth_client: FlaskClient) -> None:
    html = auth_client.get("/dashboard").get_data(as_text=True)

    srcs = re.findall(r'<script src="([^"]+)"', html)
    assert srcs
    assert all(src.startswith("/static/") for src in srcs)


def test_static_assets_are_served(client: FlaskClient) -> None:
    for path in (
        "/static/css/tokens.css",
        "/static/css/app.css",
        "/static/icons.svg",
        "/static/favicon.svg",
    ):
        assert client.get(path).status_code == 200


# Public landing page (/)


def test_landing_page_renders_for_anonymous_signup_open(client: FlaskClient) -> None:
    response = client.get("/")
    html = response.get_data(as_text=True)

    assert response.status_code == 200
    assert 'data-default-theme="dark"' in html
    assert 'class="shell"' not in html
    assert "AI-generated — a person always decides" in html
    assert "Start free" in html
    assert 'href="/signup"' in html
    assert 'href="/login"' in html
    assert 'href="https://github.com/cpt9m0/attacksurf"' in html
    assert 'aria-label="Dark mode" aria-pressed="false" :aria-pressed="pressed"' in html
    assert "script-src 'self'" in response.headers["Content-Security-Policy"]
    assert not re.search(r"<script(?![^>]*\ssrc=)[^>]*>", html)
    assert not re.search(r"\son[a-z]+\s*=", html)
    assert not re.search(r"\sstyle\s*=", html)
    assert "<style" not in html


def test_landing_page_hides_signup_when_closed_and_users_exist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(auth_service, "has_users", lambda _s: True)
    client = create_app(make_settings(env="test", secret_key="k", allow_signup=False)).test_client()

    response = client.get("/")
    html = response.get_data(as_text=True)

    assert response.status_code == 200
    assert 'href="/signup"' not in html
    assert "Start free" not in html
    assert 'href="/login"' in html
    assert "Self-host" in html
    assert 'href="#self-host"' in html


def test_landing_page_offers_signup_for_first_user_when_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(auth_service, "has_users", lambda _s: False)
    client = create_app(make_settings(env="test", secret_key="k", allow_signup=False)).test_client()

    response = client.get("/")
    html = response.get_data(as_text=True)

    assert response.status_code == 200
    assert "Start free" in html
    assert 'href="/signup"' in html


def test_landing_page_shows_dashboard_and_logout_when_authenticated(
    auth_client: FlaskClient,
) -> None:
    response = auth_client.get("/")
    html = response.get_data(as_text=True)

    assert response.status_code == 200
    assert 'href="/dashboard"' in html
    assert "Open dashboard" in html
    assert 'action="/logout"' in html
    assert 'name="csrf_token"' in html
    assert "Start free" not in html
    assert 'href="/signup"' not in html
    assert 'href="/login"' not in html


def test_dashboard_redirects_anonymous_visitor_to_login(client: FlaskClient) -> None:
    response = client.get("/dashboard")

    assert response.status_code == 302
    assert response.headers["Location"] == "/login?next=/dashboard"


def test_landing_quickstart_excludes_shell_prompts_from_copy_text(client: FlaskClient) -> None:
    response = client.get("/")
    html = response.get_data(as_text=True)

    assert response.status_code == 200
    match = re.search(
        r'<pre class="terminal-body" x-ref="value">(.*?)</pre>',
        html,
        flags=re.DOTALL,
    )
    assert match is not None
    copied_lines = re.sub(r"<[^>]+>", "", match.group(1)).splitlines()
    assert copied_lines == [
        "# Single-VPS or local evaluation",
        "git clone https://github.com/cpt9m0/attacksurf.git",
        "cd attacksurf",
        "cp .env.example .env",
        "make up  # build, migrate, start web + workers + Postgres + Redis",
    ]
    css = (STATIC / "css" / "app.css").read_text()
    assert ".terminal-prompt::before" in css
    assert 'content: "$ ";' in css

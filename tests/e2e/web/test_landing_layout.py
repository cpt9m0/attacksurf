"""Playwright layout, CSP, and dark-first theme tests for the public landing page (`/`)."""

import mimetypes
import os
from collections.abc import Callable
from pathlib import Path

import pytest
from flask import Flask
from playwright.sync_api import Browser, BrowserContext, Page, Route, expect

from attacksurf.app import create_app
from attacksurf.services import auth as auth_service
from attacksurf.web.security import CONTENT_SECURITY_POLICY
from tests.conftest import LoginAs, make_session_user
from tests.e2e.web.conftest import PHONE_WIDTH
from tests.helpers import make_settings

pytestmark = [
    pytest.mark.web_e2e,
    pytest.mark.skipif(
        os.environ.get("RUN_WEB_E2E") != "1",
        reason="needs RUN_WEB_E2E=1 + `uv run playwright install chromium`",
    ),
]

STATIC_SRC = Path(__file__).resolve().parents[3] / "src/attacksurf/web/static"
WIDE_WIDTH = 1440
THEMES = ("dark", "light")
BASE_URL = "http://attacksurf.local/"


def _make_route_handler(html: str) -> Callable[[Route], None]:
    def _handle(route: Route) -> None:
        url = route.request.url
        if "/static/" in url:
            rel = url.split("/static/", 1)[1].split("?", 1)[0]
            asset_path = (STATIC_SRC / rel).resolve()
            if asset_path.is_file() and STATIC_SRC.resolve() in asset_path.parents:
                content_type, _ = mimetypes.guess_type(asset_path.name)
                route.fulfill(
                    status=200,
                    body=asset_path.read_bytes(),
                    content_type=content_type or "application/octet-stream",
                )
                return
            route.fulfill(status=404, body="not found")
            return
        route.fulfill(
            status=200,
            body=html,
            content_type="text/html; charset=utf-8",
            headers={"Content-Security-Policy": CONTENT_SECURITY_POLICY},
        )

    return _handle


def _open_landing(
    browser: Browser,
    html: str,
    *,
    width: int,
    theme: str | None = None,
    color_scheme: str = "light",
) -> tuple[BrowserContext, Page, list[str], list[str]]:
    context = browser.new_context(
        viewport={"width": width, "height": 844 if width == PHONE_WIDTH else 900},
        color_scheme="dark" if color_scheme == "dark" else "light",
    )
    context.route(f"{BASE_URL}**", _make_route_handler(html))
    if theme is not None:
        context.add_init_script(f"window.localStorage.setItem('theme', '{theme}');")
    page = context.new_page()
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.goto(BASE_URL)
    return context, page, console_errors, page_errors


@pytest.mark.parametrize("state", ["anon_open", "anon_closed", "authenticated"])
def test_landing_page_fits_viewport_without_csp_violations(
    browser: Browser,
    app: Flask,
    login_as: LoginAs,
    monkeypatch: pytest.MonkeyPatch,
    state: str,
) -> None:
    if state == "anon_open":
        client = app.test_client()
    elif state == "anon_closed":
        monkeypatch.setattr(auth_service, "has_users", lambda _s: True)
        closed_app = create_app(make_settings(env="test", secret_key="k", allow_signup=False))
        client = closed_app.test_client()
    else:
        client = app.test_client()
        login_as(client, make_session_user())

    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)

    for width in (WIDE_WIDTH, PHONE_WIDTH):
        for theme in THEMES:
            context, page, console_errors, page_errors = _open_landing(
                browser, html, width=width, theme=theme
            )
            try:
                assert (
                    page.evaluate("() => document.documentElement.getAttribute('data-theme')")
                    == theme
                )
                scroll_w, inner_w = page.evaluate(
                    "() => [document.documentElement.scrollWidth, window.innerWidth]"
                )
                assert inner_w == width
                assert scroll_w <= inner_w, f"{state} ({width}px, {theme}) overflowed: {scroll_w}px"

                header = page.locator("header.public-header")
                if state == "authenticated":
                    expect(header.get_by_role("link", name="Dashboard")).to_be_visible()
                    expect(header.get_by_role("button", name="Log out")).to_be_visible()
                    expect(header.get_by_role("link", name="Start free")).to_have_count(0)
                    expect(header.get_by_role("link", name="Log in")).to_have_count(0)
                elif state == "anon_open":
                    expect(header.get_by_role("link", name="Start free")).to_be_visible()
                    expect(header.get_by_role("link", name="Log in")).to_be_visible()
                else:
                    expect(header.get_by_role("link", name="Start free")).to_have_count(0)
                    expect(header.get_by_role("link", name="Log in")).to_be_visible()
                    expect(header.get_by_role("link", name="Self-host").last).to_be_visible()

                assert console_errors == [], f"Console/CSP errors: {console_errors}"
                assert page_errors == [], f"Page errors: {page_errors}"
            finally:
                context.close()


def test_landing_defaults_dark_and_persists_theme_toggle(
    browser: Browser,
    app: Flask,
) -> None:
    resp = app.test_client().get("/")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)

    context, page, console_errors, page_errors = _open_landing(
        browser, html, width=WIDE_WIDTH, theme=None, color_scheme="light"
    )
    try:
        toggle = page.locator("button.theme-toggle")
        assert page.evaluate("() => document.documentElement.getAttribute('data-theme')") == "dark"
        expect(toggle).to_have_attribute("aria-pressed", "true")

        toggle.click()
        assert page.evaluate("() => document.documentElement.getAttribute('data-theme')") == "light"
        expect(toggle).to_have_attribute("aria-pressed", "false")
        assert page.evaluate("() => window.localStorage.getItem('theme')") == "light"

        page.reload()
        assert page.evaluate("() => document.documentElement.getAttribute('data-theme')") == "light"
        expect(toggle).to_have_attribute("aria-pressed", "false")
        assert console_errors == []
        assert page_errors == []
    finally:
        context.close()


def test_landing_quickstart_copy_excludes_shell_prompts(
    browser: Browser,
    app: Flask,
) -> None:
    resp = app.test_client().get("/")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)

    context, page, console_errors, page_errors = _open_landing(
        browser, html, width=WIDE_WIDTH, theme="dark"
    )
    try:
        page.evaluate(
            """() => {
                window.__copied = null;
                Object.defineProperty(navigator, "clipboard", {
                    value: {
                        writeText: (text) => {
                            window.__copied = text;
                            return Promise.resolve();
                        },
                    },
                    configurable: true,
                });
            }"""
        )
        copy_button = page.locator("button.terminal-copy")
        copy_button.click()

        expect(copy_button).to_have_attribute("aria-pressed", "true")
        expect(copy_button).to_contain_text("Copied")
        copied = page.evaluate("() => window.__copied")
        assert isinstance(copied, str)
        assert copied.splitlines() == [
            "# Single-VPS or local evaluation",
            "git clone https://github.com/cpt9m0/attacksurf.git",
            "cd attacksurf",
            "cp .env.example .env",
            "make up  # build, migrate, start web + workers + Postgres + Redis",
        ]
        prompt_content = page.evaluate(
            "() => getComputedStyle(document.querySelector('.terminal-prompt'), '::before').content"
        )
        assert prompt_content == '"$ "'
        assert console_errors == []
        assert page_errors == []
    finally:
        context.close()

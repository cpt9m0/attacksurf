"""Fixtures for browser tests of the rendered UI (issue #114).

The real templates and stylesheets run in Chromium without a server or a database: a rendered page
is written to a temporary directory next to a copy of `static/` and opened as a `file://` URL. That
keeps every check hermetic (no Compose stack, no network, no login round-trip) while still
measuring what a browser actually lays out.
"""

import os
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Protocol

import pytest
from flask import Flask
from flask.testing import FlaskClient
from playwright.sync_api import Browser, Error, Page, sync_playwright

from attacksurf.domain.findings import Severity
from attacksurf.domain.llm import ProviderKind
from attacksurf.services import (
    asset_views,
    binary_views,
    finding_views,
    github_app,
    llm_usage,
    notifications,
    org_settings,
    repo_views,
    scan_views,
    summary_views,
)
from tests.conftest import LoginAs, make_session_user

# 40 characters: the email width the issue was reproduced with.
LONG_EMAIL = "ali.ayati.mobile.width.issue@example.com"
REPO_ROOT = Path(__file__).resolve().parents[3]
STATIC = REPO_ROOT / "src/attacksurf/web/static"
PHONE_WIDTH = 390


class Shell(Protocol):
    """Open a rendered page at a viewport width (phone width unless `width` is given)."""

    def __call__(self, path: str, theme: str, *, width: int = PHONE_WIDTH) -> Page: ...


@pytest.fixture(autouse=True)
def _no_assets(monkeypatch: pytest.MonkeyPatch) -> None:
    """No database here: the pages render an empty org (DB-backed: tests/integration/web)."""
    empty = asset_views.AssetPage(items=(), page=1, pages=1, total=0)
    monkeypatch.setattr(asset_views, "list_assets", lambda *_args, **_kw: empty)
    monkeypatch.setattr(asset_views, "list_root_domains", lambda *_args, **_kw: ())
    monkeypatch.setattr(asset_views, "list_tags", lambda *_args, **_kw: ())
    monkeypatch.setattr(asset_views, "list_technologies", lambda *_args, **_kw: ())
    empty_repos = repo_views.RepoPage(items=(), page=1, pages=1, total=0)
    monkeypatch.setattr(repo_views, "list_repositories", lambda *_args, **_kw: empty_repos)
    empty_binaries = binary_views.BinaryPage(items=(), page=1, pages=1, total=0)
    monkeypatch.setattr(binary_views, "list_binaries", lambda *_args, **_kw: empty_binaries)
    no_scans = scan_views.ScanPage(items=(), page=1, pages=1, total=0)
    monkeypatch.setattr(scan_views, "list_scans", lambda *_args, **_kw: no_scans)
    monkeypatch.setattr(scan_views, "active_scan_for_root", lambda *_args, **_kw: None)
    # The dashboard and the findings list read the database too; render an empty org here.
    no_findings = finding_views.FindingPage(items=(), page=1, pages=1, total=0)
    monkeypatch.setattr(finding_views, "list_findings", lambda *_args, **_kw: no_findings)
    monkeypatch.setattr(
        finding_views,
        "list_filter_options",
        lambda *_args, **_kw: finding_views.FindingFilterOptions(roots=(), rules=()),
    )
    monkeypatch.setattr(
        finding_views,
        "get_dashboard",
        lambda *_args, **_kw: finding_views.DashboardData(
            open_findings=0, by_severity=(), newest=(), active_assets=0, roots=()
        ),
    )
    monkeypatch.setattr(summary_views, "list_latest_root_summaries", lambda *_args, **_kw: ())
    empty_org_summary = summary_views.OrgExposureSummaryView(
        state=summary_views.SummaryState.NOT_STARTED,
        notice=None,
        summary=None,
        risk_chains=(),
        candidate_count=0,
        is_stale=False,
    )
    monkeypatch.setattr(
        summary_views, "get_org_exposure_summary", lambda *_args, **_kw: empty_org_summary
    )
    default_settings = org_settings.OrgSettingsView(
        ai_enabled=True,
        provider=ProviderKind.ANTHROPIC,
        model=None,
        base_url=None,
        has_api_key=False,
        api_key_last4=None,
        monthly_token_budget=None,
    )
    default_overview = org_settings.OrgBudgetOverview(
        status="unconfigured",
        key_source=None,
        budget=org_settings.BudgetStatus(
            allowed=False,
            used_tokens=0,
            limit_tokens=None,
            reason="No organization API key or server instance LLM is configured.",
        ),
    )
    empty_usage = llm_usage.UsageSummary(
        months=6,
        current_month="2026-11",
        current_month_tokens=0,
        current_month_instance_tokens=0,
        current_month_org_tokens=0,
        current_month_cost_usd=None,
        total_tokens=0,
        total_cost_usd=None,
        rows=(),
    )
    monkeypatch.setattr(org_settings, "get_org_settings", lambda *_args, **_kw: default_settings)
    monkeypatch.setattr(
        org_settings, "get_org_budget_overview", lambda *_args, **_kw: default_overview
    )
    monkeypatch.setattr(
        org_settings,
        "get_ai_test_status",
        lambda *_args, **_kw: org_settings.AITestStatus(org_settings.AITestState.NONE),
    )
    monkeypatch.setattr(llm_usage, "get_usage_summary", lambda *_args, **_kw: empty_usage)
    monkeypatch.setattr(
        notifications,
        "get_notification_preference",
        lambda *_args, **_kw: notifications.NotificationPreferenceView(
            email_enabled=True, min_severity=Severity.HIGH
        ),
    )
    monkeypatch.setattr(github_app, "list_installations", lambda *_args, **_kw: ())


@pytest.fixture
def phone_client(app: Flask, login_as: LoginAs) -> FlaskClient:
    """A signed-in client whose email is long enough to overflow a phone-width top bar."""
    client = app.test_client()
    login_as(client, make_session_user(email=LONG_EMAIL))
    return client


@pytest.fixture(scope="module")
def browser() -> Iterator[Browser]:
    """Chromium for one test module.

    `PLAYWRIGHT_CHROMIUM_ARGS` appends launch arguments (space-separated) for environments where
    Chromium needs `--no-sandbox --disable-dev-shm-usage`; CI and desktop runs leave it unset.
    """
    args = os.environ.get("PLAYWRIGHT_CHROMIUM_ARGS", "").split()
    with sync_playwright() as playwright:
        try:
            instance = playwright.chromium.launch(args=args)
        except Error as exc:  # the browser binary is a separate download
            pytest.skip(f"Playwright chromium is not installed ({exc})")
        yield instance
        instance.close()


@pytest.fixture
def shell(browser: Browser, phone_client: FlaskClient, tmp_path: Path) -> Iterator[Shell]:
    """Render a page next to a copy of `static/` and open it at the requested width."""
    shutil.copytree(STATIC, tmp_path / "static")
    opened: list[Page] = []

    def _open(path: str, theme: str, *, width: int = PHONE_WIDTH) -> Page:
        html = phone_client.get(path).get_data(as_text=True)
        # Same document, served from disk: `/static/...` resolves to the copy next to it.
        html = html.replace('"/static/', '"static/').replace("'/static/", "'static/")
        name = path.strip("/").replace("/", "-") or "dashboard"
        document = tmp_path / f"page-{name}.html"
        document.write_text(html, encoding="utf-8")
        page = browser.new_page(viewport={"width": width, "height": 844})
        opened.append(page)
        page.goto(document.as_uri())
        # theme.js sets this from localStorage; the attribute is what the tokens key off.
        page.evaluate("theme => document.documentElement.setAttribute('data-theme', theme)", theme)
        return page

    yield _open
    for page in opened:
        page.close()

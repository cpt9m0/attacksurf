"""The repositories pages must show grouped code findings and fit every viewport (#97).

Same hermetic approach as `test_shell_layout.py`: real templates and stylesheets, rendered to disk
and opened in Chromium, so the check measures layout and the links a reviewer would actually use.
"""

import os

import pytest
from playwright.sync_api import expect

from tests.e2e.web.conftest import PHONE_WIDTH, Shell
from tests.e2e.web.ui_fixtures import REPO_COMMIT, REPO_ID, patch_populated_ui

pytestmark = [
    pytest.mark.web_e2e,
    pytest.mark.skipif(
        os.environ.get("RUN_WEB_E2E") != "1",
        reason="needs RUN_WEB_E2E=1 + `uv run playwright install chromium`",
    ),
]

WIDE_WIDTH = 1440
DETAIL_PATH = f"/repositories/{REPO_ID}"


def test_finding_category_links_to_the_forge_at_the_scanned_commit(shell: Shell) -> None:
    with patch_populated_ui():
        page = shell(DETAIL_PATH, "light", width=WIDE_WIDTH)

    secrets = page.locator("#code-category-secrets").locator("..")
    assert "Secrets" in secrets.inner_text()
    assert "1 open" in secrets.inner_text()
    link = page.get_by_role("link", name="app/config/prod.py:12")
    expect(link).to_have_attribute(
        "href",
        f"https://github.com/acme/checkout-service/blob/{REPO_COMMIT}/app/config/prod.py#L12",
    )
    assert link.get_attribute("rel") == "noreferrer noopener"
    # The test-path marker is a cue, not a link of its own.
    expect(page.get_by_text("(test or fixture path)")).to_be_visible()


def test_repository_detail_shows_the_manifest_and_scan_history(shell: Shell) -> None:
    with patch_populated_ui():
        page = shell(DETAIL_PATH, "light", width=WIDE_WIDTH)

    main = page.locator("main").inner_text()
    assert "Repository contents" in main
    assert "5.0 MiB" in main
    assert "vendor/native/blob.bin" in main
    assert "Recent scans" in main
    assert "Rescan" in page.locator(".page-header .page-actions").inner_text()


def test_fetched_repository_explains_why_it_cannot_be_rescanned(shell: Shell) -> None:
    """A fetched snapshot is a Git pack: the page says so and offers no Rescan button."""
    with patch_populated_ui(fetched_pack=True):
        page = shell(DETAIL_PATH, "light", width=WIDE_WIDTH)

    main = page.locator("main").inner_text()
    assert "Start a new fetch to scan this repository again" in main
    assert page.get_by_role("button", name="Rescan").count() == 0
    # The completed fetch scan is not a clean analysis.
    assert "No code analysis for this fetch" in main
    assert "No code findings yet" not in main


@pytest.mark.parametrize("width", [PHONE_WIDTH, WIDE_WIDTH])
def test_clean_scan_copy_describes_only_completed_checks(shell: Shell, width: int) -> None:
    """Avoid promising scanner-specific coverage for snapshots analyzed before #95."""
    with patch_populated_ui(clean_scan=True):
        page = shell(DETAIL_PATH, "light", width=width)
        scroll_width, inner_width = page.evaluate(
            "() => [document.documentElement.scrollWidth, window.innerWidth]"
        )

    main = page.locator("main").inner_text()
    assert "The completed checks found no issues." in main
    assert "vulnerable" not in main.lower()
    assert "risky code" not in main.lower()
    assert scroll_width <= inner_width


@pytest.mark.parametrize("width", [PHONE_WIDTH, WIDE_WIDTH])
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_fetched_repository_notice_does_not_overflow(shell: Shell, width: int, theme: str) -> None:
    with patch_populated_ui(fetched_pack=True):
        page = shell(DETAIL_PATH, theme, width=width)
        scroll_width, inner_width = page.evaluate(
            "() => [document.documentElement.scrollWidth, window.innerWidth]"
        )
    assert inner_width == width
    assert scroll_width <= inner_width


def test_repository_list_shows_category_chips(shell: Shell) -> None:
    with patch_populated_ui():
        page = shell("/repositories", "light", width=WIDE_WIDTH)

    row = page.locator("table.data tbody tr").filter(has_text="github.com/acme/checkout-service")
    text = row.inner_text()
    assert "Secrets" in text
    assert "Vulnerable dependencies" in text
    assert "GitHub" in text


@pytest.mark.parametrize("width", [PHONE_WIDTH, WIDE_WIDTH])
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_repository_pages_do_not_overflow(shell: Shell, width: int, theme: str) -> None:
    with patch_populated_ui():
        for path in ("/repositories", DETAIL_PATH):
            page = shell(path, theme, width=width)
            scroll_width, inner_width = page.evaluate(
                "() => [document.documentElement.scrollWidth, window.innerWidth]"
            )
            assert inner_width == width
            assert scroll_width <= inner_width, f"{path} ({width}px, {theme}) overflowed"


def test_long_file_paths_wrap_inside_the_finding_block(shell: Shell) -> None:
    with patch_populated_ui():
        page = shell(DETAIL_PATH, "light", width=PHONE_WIDTH)

    overflow = page.evaluate(
        """() => {
            const list = document.querySelector('.file-list');
            return {client: list.clientWidth, scroll: list.scrollWidth};
        }"""
    )
    assert overflow["scroll"] <= overflow["client"]


def test_current_nav_item_is_scrolled_into_view_on_a_phone(shell: Shell) -> None:
    """Six nav items do not fit 390px: the current page's tab must not start hidden (#97)."""
    with patch_populated_ui():
        page = shell("/repositories", "light")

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
    assert layout["label"] == "Repositories"
    assert layout["visible"] is True


def test_repository_detail_shows_ai_risk_summary_with_secrets_to_rotate(shell: Shell) -> None:
    with patch_populated_ui():
        page = shell(DETAIL_PATH, "light", width=WIDE_WIDTH)

    summary_card = page.locator("#scan-summary")
    expect(summary_card).to_be_visible()
    text = summary_card.inner_text()
    assert "AI risk summary" in text
    assert "What this repository is" in text
    assert "Exposed surfaces" in text
    assert "Secrets to rotate first" in text
    assert "Top risks" in text
    assert (
        summary_card.get_by_role(
            "link", name="AWS access key committed in app/config/prod.py"
        ).count()
        >= 1
    )

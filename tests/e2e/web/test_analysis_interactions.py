"""Exercise the real HTMX swaps that affect keyboard focus, with no live network."""

import os
import re
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from flask.testing import FlaskClient
from playwright.sync_api import Browser, Page, Route, expect

from attacksurf.infra.storage import LocalArtifactStore
from attacksurf.web import uploads
from tests.e2e.web.ui_fixtures import SCAN_RUNNING_ID, patch_populated_ui

pytestmark = [
    pytest.mark.web_e2e,
    pytest.mark.skipif(
        os.environ.get("RUN_WEB_E2E") != "1",
        reason="needs RUN_WEB_E2E=1 + `uv run playwright install chromium`",
    ),
]
ORIGIN = "http://attacksurf.test"


@pytest.fixture
def app_page(browser: Browser, phone_client: FlaskClient) -> Iterator[Page]:
    """Relay Chromium requests directly to Flask's test client, including HTMX form data."""
    page = browser.new_page(viewport={"width": 390, "height": 844})

    def dispatch(route: Route) -> None:
        if not route.request.url.startswith(f"{ORIGIN}/"):
            route.abort()
            return
        request = route.request
        path = urlsplit(request.url)
        headers = {
            name: value
            for name, value in request.headers.items()
            if name in {"content-type", "hx-request", "x-csrftoken"}
        }
        response = phone_client.open(
            path.path,
            query_string=path.query,
            method=request.method,
            headers=headers,
            data=request.post_data_buffer,
        )
        route.fulfill(
            status=response.status_code,
            headers=dict(response.headers),
            body=response.get_data(),
        )

    page.route("**/*", dispatch)
    yield page
    page.close()


def test_rejected_repo_upload_focuses_the_file_input(
    app_page: Page, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Enable intake. The real use case rejects these bytes before touching storage or doing SQL.
    store = LocalArtifactStore(tmp_path / "store", tmp_path / "staged", None)
    monkeypatch.setattr(uploads, "get_artifact_store", lambda: store)
    app_page.goto(f"{ORIGIN}/assets")
    app_page.get_by_role("tab", name="Upload a codebase").press("Enter")
    archive = app_page.get_by_label("Archive", exact=True)
    archive.set_input_files(
        {"name": "broken.zip", "mimeType": "application/zip", "buffer": b"Not an archive"}
    )

    with app_page.expect_response(f"{ORIGIN}/assets/upload") as posted:
        app_page.get_by_role("button", name="Upload and scan").press("Enter")

    assert posted.value.status == 415
    expect(archive).to_have_attribute("aria-invalid", "true")
    expect(archive).to_have_accessible_description(re.compile(r"Upload a \.zip"))
    expect(archive).to_be_focused(timeout=1500)


def test_scan_progress_keeps_focus_on_the_same_job_after_a_poll(app_page: Page) -> None:
    with patch_populated_ui():
        app_page.goto(f"{ORIGIN}/scans/{SCAN_RUNNING_ID}")
        progress = app_page.locator("#scan-progress").element_handle()
        # Two jobs share an asset; preserving focus by asset ID would jump to the wrong row.
        job = app_page.get_by_role("row").filter(has_text="dns.takeover")
        link = job.get_by_role("link")
        link.focus()
        expect(link).to_be_focused()

        app_page.wait_for_function("progress => !progress.isConnected", arg=progress)
        expect(link).to_be_focused(timeout=1500)

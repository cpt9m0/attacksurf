"""Repositories UI (#97) against real Postgres: list, detail, rescan, tenant isolation."""

import io
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from attacksurf.domain.artifacts import ArtifactKind
from attacksurf.domain.assets import AssetSource, AssetType
from attacksurf.domain.findings import EvidenceKind, Severity
from attacksurf.domain.github_app import InstallationStatus
from attacksurf.domain.scans import ScanStatus, ScanTrigger
from attacksurf.domain.verification import VerificationMethod, VerificationStatus
from attacksurf.infra.db.models import (
    Artifact,
    Asset,
    GitHubInstallation,
    Job,
    Membership,
    Org,
    Scan,
    User,
    Verification,
)
from attacksurf.services.assets import record_asset
from attacksurf.services.verifications import ensure_repo_verification
from tests.fakes import FakeQueue
from tests.integration.factories import make_finding
from tests.integration.web.conftest import CSRF, HTMX, signup

ZIP = (Path(__file__).resolve().parents[2] / "fixtures" / "archives" / "ok.zip").read_bytes()
COMMIT = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
INLINE_CODE = (
    re.compile(r"<script(?![^>]*\ssrc=)[^>]*>"),
    re.compile(r"\son[a-z]+\s*="),
    re.compile(r"\sstyle\s*="),
)
T0 = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)


def _csrf(client: FlaskClient, path: str) -> str:
    match = CSRF.search(client.get(path).get_data(as_text=True))
    assert match
    return match.group(1)


def _upload(client: FlaskClient) -> str:
    """Upload the fixture archive and return the resulting repo asset's URL."""
    response = client.post(
        "/assets/upload",
        data={
            "archive": (io.BytesIO(ZIP), "checkout-service.tar.gz"),
            "csrf_token": _csrf(client, "/assets"),
        },
        content_type="multipart/form-data",
        headers=HTMX,
    )
    assert response.status_code == 200
    return response.headers["HX-Redirect"]


def _org_of(session: Session, email: str) -> Org:
    user = session.scalars(select(User).where(User.email == email)).one()
    membership = session.scalars(select(Membership).where(Membership.user_id == user.id)).one()
    return session.get_one(Org, membership.org_id)


def _repo(
    session: Session,
    org: Org,
    value: str = "upload/checkout-service",
    *,
    details: dict[str, object] | None = None,
) -> Asset:
    asset = record_asset(session, org.id, AssetType.REPO, value, source=AssetSource.USER)
    asset.details = dict(details or {})
    session.commit()
    return asset


def _artifact(session: Session, org: Org, asset: Asset) -> Artifact:
    now = datetime.now(UTC)
    artifact = Artifact(
        org_id=org.id,
        asset_id=asset.id,
        kind=ArtifactKind.REPO,
        sha256="a" * 64,
        size_bytes=1024,
        storage_key=f"{org.id}/{uuid4()}",
        key_envelope=b"\x01" + b"e" * 60,
        delete_after=now + timedelta(days=1),
    )
    session.add(artifact)
    session.commit()
    return artifact


def _scan(
    session: Session,
    org: Org,
    asset: Asset,
    *,
    status: ScanStatus = ScanStatus.COMPLETED,
    revision: str | None = COMMIT,
) -> Scan:
    scan = Scan(
        org_id=org.id,
        root_asset_id=asset.id,
        profile="code",
        status=status,
        triggered_by=ScanTrigger.USER,
        started_at=T0,
        finished_at=T0 if status is ScanStatus.COMPLETED else None,
        stats={} if revision is None else {"revision": revision},
    )
    scan.created_at = T0
    session.add(scan)
    session.commit()
    return scan


def _finding(
    session: Session,
    org: Org,
    asset: Asset,
    *,
    rule_id: str = "code.secrets.aws_access_key",
    title: str = "Hardcoded AWS access key",
    severity: Severity = Severity.HIGH,
    occurrences: list[dict[str, object]] | None = None,
    data: dict[str, object] | None = None,
    suppressed: bool = False,
    suppression_reason: str | None = None,
) -> UUID:
    payload: dict[str, object] = data if data is not None else {"occurrences": occurrences or []}
    finding = make_finding(
        session,
        org.id,
        asset.id,
        rule_id=rule_id,
        title=title,
        severity=severity,
        location="secret:abcd",
        scanner="code.secrets",
        evidence=((EvidenceKind.RAW, payload),),
        suppressed=suppressed,
        suppression_reason=suppression_reason,
    )
    session.commit()
    return finding.id


def _finish_upload_scan(session: Session, asset_id: UUID) -> Scan:
    scan = session.scalars(select(Scan).where(Scan.root_asset_id == asset_id)).one()
    scan.status = ScanStatus.COMPLETED
    scan.started_at = scan.started_at or T0
    scan.finished_at = T0
    session.commit()
    return scan


def test_list_page_shows_an_uploaded_repository_and_its_snapshot(upload_app: Flask) -> None:
    client = signup(upload_app, "alice@example.com")
    _upload(client)

    html = client.get("/repositories").get_data(as_text=True)

    assert "<h1>Repositories</h1>" in html
    assert 'href="/repositories" aria-current="page"' in html
    assert "upload/checkout-service" in html
    assert "Uploaded archive" in html
    assert "Snapshot" in html
    assert 'href="/repositories/' in html


def test_list_page_offers_the_upload_flow_when_there_are_no_repositories(db_app: Flask) -> None:
    client = signup(db_app, "alice@example.com")

    html = client.get("/repositories").get_data(as_text=True)

    assert "No repositories yet" in html
    assert 'class="btn btn-primary" href="/assets"' in html


def test_empty_list_keeps_the_default_navigation(upload_app: Flask) -> None:
    html = signup(upload_app, "nobody@example.com").get("/repositories").get_data(as_text=True)

    assert "No repositories yet" in html
    assert 'aria-current="page"' in html.split("<h1>")[0]  # the nav item, not a tab


def test_detail_page_groups_code_findings_with_file_locations(
    upload_app: Flask, db_session: Session
) -> None:
    client = signup(upload_app, "alice@example.com")
    asset_id = UUID(_upload(client).removeprefix("/assets/"))
    org = _org_of(db_session, "alice@example.com")
    _finish_upload_scan(db_session, asset_id)
    _finding(
        db_session,
        org,
        db_session.get_one(Asset, asset_id),
        title="Hardcoded AWS access key",
        occurrences=[
            {"path": "app/config/prod.py", "line": 12},
            {"path": "tests/test_config.py", "line": 3, "test_path": True},
        ],
    )

    html = client.get(f"/repositories/{asset_id}").get_data(as_text=True)

    assert 'id="code-category-secrets"' in html
    assert "Hardcoded AWS access key" in html
    assert "code.secrets.aws_access_key" in html
    assert "app/config/prod.py:12" in html
    assert "tests/test_config.py:3" in html
    assert "(test or fixture path)" in html
    assert 'class="card-title" id="repo-manifest-title"' in html
    assert "https://github.com/acme" not in html  # an upload has no forge


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (ScanStatus.COMPLETED, "No code findings yet"),
        (ScanStatus.FAILED, "The last scan did not finish"),
        (ScanStatus.CANCELLED, "The last scan did not finish"),
        (ScanStatus.QUEUED, "The analysis hasn&#39;t finished yet"),
        (ScanStatus.RUNNING, "The analysis hasn&#39;t finished yet"),
    ],
)
def test_detail_page_empty_state_only_claims_a_clean_scan_after_a_completed_one(
    db_app: Flask, db_session: Session, status: ScanStatus, message: str
) -> None:
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    repo = _repo(db_session, org)
    _scan(db_session, org, repo, status=status, revision=None)

    html = client.get(f"/repositories/{repo.id}").get_data(as_text=True)

    assert message in html
    if status is ScanStatus.COMPLETED:
        assert "The completed checks found no issues." in html
        # Do not promise specific coverage: older scans ran only code.secrets.
        assert "vulnerable" not in html
        assert "risky code" not in html
        assert "CI/CD" not in html
    else:
        assert "No code findings yet" not in html


def test_queued_repository_rescan_links_to_progress_not_a_running_scan(
    db_app: Flask, db_session: Session
) -> None:
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    repo = _repo(db_session, org)
    _artifact(db_session, org, repo)
    _scan(db_session, org, repo)
    scan = _scan(db_session, org, repo, status=ScanStatus.QUEUED)
    repo_id, scan_id = repo.id, scan.id

    html = client.get(f"/repositories/{repo_id}").get_data(as_text=True)

    assert re.search(rf'href="/scans/{scan_id}">\s*View scan progress\s*</a>', html)


def test_clean_archive_guides_users_to_upload_updated_code(
    db_app: Flask, db_session: Session
) -> None:
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    repo = _repo(db_session, org, details={"upload": {"filename": "checkout.zip"}})
    _artifact(db_session, org, repo)
    _scan(db_session, org, repo)

    html = client.get(f"/repositories/{repo.id}").get_data(as_text=True)

    assert "Upload a new archive to check updated code." in html
    assert "Rescan after changing the code" not in html


def test_detail_page_links_a_github_location_at_the_scanned_commit(
    db_app: Flask, db_session: Session
) -> None:
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    repo = _repo(db_session, org, "github.com/acme/checkout")
    _artifact(db_session, org, repo)
    _scan(db_session, org, repo, revision=COMMIT)
    _finding(
        db_session,
        org,
        repo,
        occurrences=[{"path": "src/main.py", "line": 7}],
    )

    html = client.get(f"/repositories/{repo.id}").get_data(as_text=True)

    assert f'href="https://github.com/acme/checkout/blob/{COMMIT}/src/main.py#L7"' in html
    assert 'rel="noreferrer noopener"' in html
    assert "src/main.py:7" in html
    assert 'id="ownership"' in html
    assert "Start verification" in html
    assert "GitHub" in html


def test_detail_page_shows_the_manifest_and_languages_of_the_last_analysis(
    db_app: Flask, db_session: Session
) -> None:
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    repo = _repo(
        db_session,
        org,
        details={
            "upload": {"filename": "checkout.tar.gz"},
            "secrets_scan": {
                "format": "tar.gz",
                "files": 128,
                "total_bytes": 3 * 1024 * 1024,
                "skipped": 1,
                "skipped_sample": [{"path": "vendor/blob.bin", "reason": "unsupported_type"}],
            },
            "languages": ["Python"],
        },
    )
    _artifact(db_session, org, repo)
    _scan(db_session, org, repo, revision="b" * 64)

    html = client.get(f"/repositories/{repo.id}").get_data(as_text=True)

    assert "checkout.tar.gz" in html
    assert ">tar.gz<" in html
    assert ">128<" in html
    assert "3.0 MiB" in html
    assert "vendor/blob.bin" in html
    assert "unsupported type" in html
    assert "Python" in html
    assert "Not required for an uploaded archive" in html


def test_detail_page_offers_a_rescan_only_with_a_live_snapshot(
    db_app: Flask, db_session: Session
) -> None:
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    with_snapshot = _repo(db_session, org, "upload/with-snapshot")
    without = _repo(db_session, org, "upload/expired")
    with_snapshot_id, without_id = with_snapshot.id, without.id
    _artifact(db_session, org, with_snapshot)

    kept = client.get(f"/repositories/{with_snapshot_id}").get_data(as_text=True)
    expired = client.get(f"/repositories/{without_id}").get_data(as_text=True)

    assert f'action="/repositories/{with_snapshot_id}/rescan"' in kept
    assert "No stored snapshot to rescan" not in kept
    assert "No stored snapshot to rescan" in expired
    assert f'action="/repositories/{without_id}/rescan"' not in expired


@pytest.mark.parametrize("history_scanned", [False, True], ids=["fetch-only", "analyzed"])
def test_detail_page_hides_rescan_for_a_fetched_git_pack(
    db_app: Flask, db_session: Session, history_scanned: bool
) -> None:
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    repo = _repo(
        db_session,
        org,
        "github.com/acme/checkout",
        details={"repo": {"source": "url", "commit_sha": COMMIT}},
    )
    now = datetime.now(UTC)
    db_session.add(
        Verification(
            org_id=org.id,
            asset_id=repo.id,
            method=VerificationMethod.REPO_FILE,
            token="verified-pack-token",
            status=VerificationStatus.VERIFIED,
            verified_at=now - timedelta(hours=1),
            expires_at=now + timedelta(hours=23),
        )
    )
    db_session.commit()
    _artifact(db_session, org, repo)
    scan = _scan(db_session, org, repo, revision=COMMIT)
    repo_id = repo.id
    if history_scanned:
        scan.stats = {
            **scan.stats,
            "history_depth": 17,
            "secrets_scan": {"history_scanned": True, "suppressed": 0},
        }
        db_session.commit()
        progress = client.get(f"/scans/{scan.id}").get_data(as_text=True)
        assert "fetch depth of 17" in progress
        assert "submodule contents and Git LFS objects" in progress

    html = client.get(f"/repositories/{repo_id}").get_data(as_text=True)
    detail = client.get(f"/api/v1/repositories/{repo_id}").get_json()

    assert "Start a new fetch to scan this repository again" in html
    assert f'action="/repositories/{repo_id}/rescan"' not in html
    assert ("No code analysis for this fetch" in html) is not history_scanned
    assert ("No code findings yet" in html) is history_scanned
    assert detail["awaiting_pack_analysis"] is not history_scanned


def test_detail_page_has_no_inline_code(db_app: Flask, db_session: Session) -> None:
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    repo = _repo(db_session, org, "github.com/acme/checkout")
    _finding(db_session, org, repo, occurrences=[{"path": "src/main.py", "line": 7}])

    for path in ("/repositories", f"/repositories/{repo.id}"):
        html = client.get(path).get_data(as_text=True)
        for pattern in INLINE_CODE:
            assert not pattern.search(html), path
        assert "<style" not in html


def test_repository_asset_page_links_to_the_repository_view(
    upload_app: Flask, db_session: Session
) -> None:
    client = signup(upload_app, "alice@example.com")
    asset_id = UUID(_upload(client).removeprefix("/assets/"))

    html = client.get(f"/assets/{asset_id}").get_data(as_text=True)

    assert f'href="/repositories/{asset_id}"' in html
    assert "Open repository view" in html


def test_rescan_queues_a_scan_and_navigates_to_it(upload_app: Flask, db_session: Session) -> None:
    client = signup(upload_app, "alice@example.com")
    asset_id = UUID(_upload(client).removeprefix("/assets/"))
    _finish_upload_scan(db_session, asset_id)

    response = client.post(
        f"/repositories/{asset_id}/rescan", data={"csrf_token": _csrf(client, "/repositories")}
    )

    new_scan = db_session.scalars(
        select(Scan).where(Scan.root_asset_id == asset_id, Scan.status == ScanStatus.QUEUED)
    ).one()
    artifact = db_session.scalars(select(Artifact).where(Artifact.asset_id == asset_id)).one()
    assert response.status_code == 303
    assert response.headers["Location"] == f"/scans/{new_scan.id}"
    assert new_scan.stats["revision"] == artifact.sha256


def test_rescan_while_a_scan_runs_navigates_to_that_scan(
    upload_app: Flask, db_session: Session
) -> None:
    client = signup(upload_app, "alice@example.com")
    asset_id = UUID(_upload(client).removeprefix("/assets/"))
    running = db_session.scalars(select(Scan).where(Scan.root_asset_id == asset_id)).one()

    response = client.post(
        f"/repositories/{asset_id}/rescan", data={"csrf_token": _csrf(client, "/repositories")}
    )

    assert response.status_code == 303
    assert response.headers["Location"] == f"/scans/{running.id}"
    assert len(db_session.scalars(select(Scan)).all()) == 1


def test_rescan_without_a_snapshot_flashes_and_queues_nothing(
    upload_app: Flask, db_session: Session
) -> None:
    client = signup(upload_app, "alice@example.com")
    asset_id = UUID(_upload(client).removeprefix("/assets/"))
    _finish_upload_scan(db_session, asset_id)
    artifact = db_session.scalars(select(Artifact).where(Artifact.asset_id == asset_id)).one()
    artifact.deleted_at = datetime.now(UTC)
    artifact.key_envelope = None
    db_session.commit()

    response = client.post(
        f"/repositories/{asset_id}/rescan",
        data={"csrf_token": _csrf(client, "/repositories")},
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert "No stored snapshot to rescan" in response.get_data(as_text=True)
    assert len(db_session.scalars(select(Scan)).all()) == 1


def test_rescan_requires_csrf(upload_app: Flask, db_session: Session) -> None:
    client = signup(upload_app, "alice@example.com")
    asset_id = UUID(_upload(client).removeprefix("/assets/"))
    _finish_upload_scan(db_session, asset_id)

    response = client.post(f"/repositories/{asset_id}/rescan")

    assert response.status_code == 400
    assert len(db_session.scalars(select(Scan)).all()) == 1


def test_repository_pages_are_hidden_from_another_org(
    upload_app: Flask, db_session: Session
) -> None:
    alice = signup(upload_app, "alice@example.com")
    asset_id = UUID(_upload(alice).removeprefix("/assets/"))
    bob = signup(upload_app, "bob@other.example")

    assert bob.get(f"/repositories/{asset_id}").status_code == 404
    assert bob.get(f"/api/v1/repositories/{asset_id}").status_code == 404
    assert (
        bob.post(
            f"/repositories/{asset_id}/rescan",
            data={"csrf_token": _csrf(bob, "/assets")},
        ).status_code
        == 404
    )
    listing = bob.get("/api/v1/repositories").get_data(as_text=True)
    assert "upload/checkout-service" not in listing
    assert "upload/checkout-service" not in bob.get("/repositories").get_data(as_text=True)


def test_json_api_lists_and_describes_a_repository(db_app: Flask, db_session: Session) -> None:
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    repo = _repo(db_session, org, "github.com/acme/checkout")
    _artifact(db_session, org, repo)
    _scan(db_session, org, repo, revision=COMMIT)
    _finding(db_session, org, repo, occurrences=[{"path": "src/main.py", "line": 7}])

    listing = client.get("/api/v1/repositories").get_json()
    detail = client.get(f"/api/v1/repositories/{repo.id}").get_json()

    item = listing["items"][0]
    assert (listing["total"], item["value"], item["source"]) == (
        1,
        "github.com/acme/checkout",
        "github",
    )
    assert item["revision"]["kind"] == "commit"
    assert item["categories"] == [{"category": "secrets", "label": "Secrets", "count": 1}]
    assert item["last_scan_status"] == "completed"
    assert detail["repo"]["value"] == "github.com/acme/checkout"
    assert detail["groups"][0]["category"] == "secrets"
    location = detail["groups"][0]["findings"][0]["locations"][0]
    assert location == {
        "path": "src/main.py",
        "line": 7,
        "test_path": False,
        "href": f"https://github.com/acme/checkout/blob/{COMMIT}/src/main.py#L7",
        "commit_sha": None,
    }
    assert detail["scans"][0]["revision"]["short"] == COMMIT[:12]
    assert detail["manifest"] is None


def test_json_rescan_returns_the_queued_scan(
    upload_app: Flask, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("attacksurf.web.api.v1.get_task_queue", lambda: FakeQueue(db_session))
    client = signup(upload_app, "alice@example.com")
    asset_id = UUID(_upload(client).removeprefix("/assets/"))
    _finish_upload_scan(db_session, asset_id)
    csrf = _csrf(client, "/repositories")

    response = client.post(f"/api/v1/repositories/{asset_id}/rescan", headers={"X-CSRFToken": csrf})

    assert response.status_code == 201
    body = response.get_json()
    assert body["scan"]["status"] == "queued"
    assert response.headers["Location"] == f"/api/v1/scans/{body['scan']['id']}"


def test_json_rescan_conflicts_with_a_running_scan(
    upload_app: Flask, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("attacksurf.web.api.v1.get_task_queue", lambda: FakeQueue(db_session))
    client = signup(upload_app, "alice@example.com")
    asset_id = UUID(_upload(client).removeprefix("/assets/"))
    running = db_session.scalars(select(Scan).where(Scan.root_asset_id == asset_id)).one()
    csrf = _csrf(client, "/repositories")

    response = client.post(f"/api/v1/repositories/{asset_id}/rescan", headers={"X-CSRFToken": csrf})

    assert response.status_code == 409
    assert response.get_json()["scan_id"] == str(running.id)


def test_json_rescan_refuses_a_fetched_git_pack(
    db_app: Flask, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    repo = _repo(
        db_session,
        org,
        "github.com/acme/checkout",
        details={"repo": {"source": "url", "commit_sha": COMMIT}},
    )
    _artifact(db_session, org, repo)
    repo_id = repo.id
    queued = FakeQueue(db_session)
    monkeypatch.setattr("attacksurf.web.api.v1.get_task_queue", lambda: queued)

    response = client.post(
        f"/api/v1/repositories/{repo_id}/rescan",
        headers={"X-CSRFToken": _csrf(client, "/repositories")},
    )

    assert response.status_code == 422
    assert response.get_json()["message"] == "Start a new fetch to scan this repository again."
    assert queued.workflows == []
    assert db_session.scalars(select(Scan)).all() == []


def test_repository_findings_keep_source_suppression_metadata(
    db_app: Flask, db_session: Session
) -> None:
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    repo = _repo(db_session, org)
    _finding(
        db_session,
        org,
        repo,
        suppressed=True,
        suppression_reason="gitleaksignore",
        occurrences=[{"path": "src/main.py", "line": 7}],
    )
    _finding(db_session, org, repo, rule_id="code.deps.vulnerable", title="urllib3 is vulnerable")

    html = client.get(f"/repositories/{repo.id}").get_data(as_text=True)
    detail = client.get(f"/api/v1/repositories/{repo.id}").get_json()

    assert html.count("Suppressed by") == 1
    assert ".gitleaksignore" in html
    findings = {item["rule_id"]: item for group in detail["groups"] for item in group["findings"]}
    assert (
        findings["code.secrets.aws_access_key"]["suppressed"],
        findings["code.secrets.aws_access_key"]["suppression_reason"],
    ) == (True, "gitleaksignore")
    assert (
        findings["code.deps.vulnerable"]["suppressed"],
        findings["code.deps.vulnerable"]["suppression_reason"],
    ) == (False, None)


def test_repository_findings_show_when_the_scanner_capped_locations(
    db_app: Flask, db_session: Session
) -> None:
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    repo = _repo(db_session, org)
    occurrences = [{"path": f"src/file_{index}.py", "line": index + 1} for index in range(20)]
    _finding(
        db_session,
        org,
        repo,
        data={"occurrences": occurrences, "occurrences_truncated": True},
    )

    html = client.get(f"/repositories/{repo.id}").get_data(as_text=True)
    detail = client.get(f"/api/v1/repositories/{repo.id}").get_json()

    assert "the scanner caps this list, so more may exist" in html
    assert "Showing 20 of 20 locations" not in html
    finding = detail["groups"][0]["findings"][0]
    assert finding["locations_truncated"] is True


def test_findings_that_are_not_code_findings_do_not_change_the_total(
    db_app: Flask, db_session: Session
) -> None:
    """The grouped sections and the header count must agree: only `code.*` findings count."""
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    repo = _repo(db_session, org)
    _finding(db_session, org, repo, rule_id="code.deps.vulnerable", severity=Severity.MEDIUM)
    _finding(
        db_session,
        org,
        repo,
        rule_id="dns.email.dmarc_missing",
        title="No DMARC record",
        severity=Severity.LOW,
    )
    _finding(
        db_session,
        org,
        repo,
        rule_id="code.secrets.other",
        title="Old key",
        severity=Severity.LOW,
    )

    detail = client.get(f"/api/v1/repositories/{repo.id}").get_json()

    assert detail["open_findings"] == 2
    assert [group["category"] for group in detail["groups"]] == ["secrets", "dependencies"]


@pytest.mark.parametrize("path", ["/repositories", "/repositories/{id}"])
def test_repository_pages_redirect_to_login_when_signed_out(
    db_app: Flask, db_session: Session, path: str
) -> None:
    org = Org(name="acme", slug="acme")
    db_session.add(org)
    db_session.commit()
    repo = _repo(db_session, org)

    response = db_app.test_client().get(path.format(id=repo.id))

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_detail_page_says_when_the_finding_list_is_truncated(
    upload_app: Flask, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = signup(upload_app, "alice@example.com")
    asset_id = UUID(_upload(client).removeprefix("/assets/"))
    org = _org_of(db_session, "alice@example.com")
    _finish_upload_scan(db_session, asset_id)
    asset = db_session.get_one(Asset, asset_id)
    _finding(db_session, org, asset, rule_id="code.secrets.aws_access_key")
    _finding(
        db_session,
        org,
        asset,
        rule_id="code.deps.vulnerable",
        title="urllib3 1.26.4 is vulnerable",
        severity=Severity.MEDIUM,
    )
    monkeypatch.setattr("attacksurf.services.repo_views.MAX_FINDINGS", 1)

    html = client.get(f"/repositories/{asset_id}").get_data(as_text=True)

    assert "Showing the highest-severity findings." in html
    # The cap cut this category out of the list; its heading and count must still be on the page.
    assert 'id="code-category-dependencies"' in html
    assert "None of these findings are in the list shown on this page." in html


def test_public_repo_detail_shows_interactive_ownership_card_and_verify_route(
    db_app: Flask, db_session: Session
) -> None:
    queue = FakeQueue(db_session)
    db_app.extensions["task_queue"] = queue
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    repo = _repo(
        db_session,
        org,
        "github.com/acme/public-repo",
        details={"repo": {"source": "url", "commit_sha": COMMIT}},
    )
    verification = ensure_repo_verification(db_session, org.id, repo.id)
    db_session.commit()
    _scan(db_session, org, repo, revision=COMMIT)

    html = client.get(f"/repositories/{repo.id}").get_data(as_text=True)

    assert 'id="ownership"' in html
    assert ".attacksurf-verify" in html
    assert f"attacksurf-verification={verification.token}" in html
    assert "Verify now" in html
    assert "Verification required before scanning" in html
    for pattern in INLINE_CODE:
        assert not pattern.search(html)
    assert "<style" not in html

    # Verify now queues `fetch.repository` with stage="verify" and redirects back to repo detail.
    resp = client.post(
        f"/assets/{repo.id}/verify",
        data={"csrf_token": _csrf(client, f"/repositories/{repo.id}"), "action": "check"},
    )
    assert resp.status_code == 303
    assert resp.headers["Location"].endswith(f"/repositories/{repo.id}")
    assert queue.sent[-1][0] == "fetch.repository"
    verify_job = db_session.get_one(Job, queue.sent[-1][2])
    assert verify_job.stage == "verify"
    assert verify_job.scan_id is None
    assert verify_job.asset_id == repo.id

    # HTMX POST rotates token and returns the updated ownership card fragment.
    htmx_resp = client.post(
        f"/assets/{repo.id}/verify",
        data={"csrf_token": _csrf(client, f"/repositories/{repo.id}"), "action": "rotate"},
        headers=HTMX,
    )
    assert htmx_resp.status_code == 200
    htmx_html = htmx_resp.get_data(as_text=True)
    assert 'id="ownership"' in htmx_html
    assert ".attacksurf-verify" in htmx_html


def test_github_app_repo_detail_shows_verified_via_app_without_file_card(
    db_app: Flask, db_session: Session
) -> None:
    client = signup(db_app, "alice@example.com")
    org = _org_of(db_session, "alice@example.com")
    db_session.add(
        GitHubInstallation(
            org_id=org.id,
            installation_id=4242,
            account="acme",
            account_type="Organization",
            status=InstallationStatus.ACTIVE,
        )
    )
    db_session.flush()
    repo = _repo(
        db_session,
        org,
        "github.com/acme/app-repo",
        details={
            "github": {
                "installation_id": 4242,
                "verified_by_installation": True,
            }
        },
    )

    html = client.get(f"/repositories/{repo.id}").get_data(as_text=True)

    assert "Verified via GitHub App" in html
    assert 'id="ownership"' not in html
    assert ".attacksurf-verify" not in html


def test_repo_verify_route_enforces_csrf_and_tenant_isolation(
    db_app: Flask, db_session: Session
) -> None:
    alice = signup(db_app, "alice@example.com")
    alice_org = _org_of(db_session, "alice@example.com")
    repo = _repo(db_session, alice_org, "github.com/acme/isolated")
    ensure_repo_verification(db_session, alice_org.id, repo.id)
    db_session.commit()

    # Missing CSRF token is rejected.
    bad_csrf = alice.post(f"/assets/{repo.id}/verify", data={"action": "check"})
    assert bad_csrf.status_code == 400

    # Another org's admin gets 404.
    bob = signup(db_app, "bob@example.com")
    bob_csrf = _csrf(bob, "/repositories")
    cross_org = bob.post(
        f"/assets/{repo.id}/verify",
        data={"csrf_token": bob_csrf, "action": "check"},
    )
    assert cross_org.status_code == 404

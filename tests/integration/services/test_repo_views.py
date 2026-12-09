"""Repositories UI read side (#97) against real Postgres: list, detail, groups, manifest, scans."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy.orm import Session

from attacksurf.domain.artifacts import ArtifactKind
from attacksurf.domain.assets import AssetNotFound, AssetSource, AssetType
from attacksurf.domain.findings import EvidenceKind, FindingStatus, Severity
from attacksurf.domain.scans import ScanStatus, ScanTrigger
from attacksurf.domain.verification import VerificationMethod, VerificationStatus
from attacksurf.infra.db.models import Artifact, Asset, Org, Scan, Verification
from attacksurf.services.assets import record_asset
from attacksurf.services.repo_views import (
    CATEGORY_ORDER,
    MAX_LOCATIONS,
    FindingCategory,
    get_repository,
    list_repositories,
    repo_revision,
)
from tests.integration.factories import make_finding

COMMIT = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
SNAPSHOT = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
T0 = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)


def _org(session: Session, name: str = "acme") -> Org:
    org = Org(name=name, slug=name)
    session.add(org)
    session.commit()
    return org


def _repo(
    session: Session,
    org: Org,
    value: str = "upload/checkout-service",
    *,
    details: dict[str, object] | None = None,
    is_active: bool = True,
) -> Asset:
    asset = record_asset(session, org.id, AssetType.REPO, value, source=AssetSource.USER)
    asset.details = dict(details or {})
    asset.is_active = is_active
    asset.deactivated_at = None if is_active else datetime.now(UTC)
    session.commit()
    return asset


def _artifact(
    session: Session, org: Org, asset: Asset, *, deleted: bool = False, sha: str = SNAPSHOT
) -> Artifact:
    now = datetime.now(UTC)
    artifact = Artifact(
        org_id=org.id,
        asset_id=asset.id,
        kind=ArtifactKind.REPO,
        sha256=sha,
        size_bytes=1024,
        storage_key=f"{org.id}/{uuid4()}",
        key_envelope=None if deleted else b"\x01" + b"e" * 60,
        delete_after=now + timedelta(days=1),
        deleted_at=now if deleted else None,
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
    revision: str | None = SNAPSHOT,
    created_at: datetime = T0,
    finished_at: datetime | None = T0,
) -> Scan:
    scan = Scan(
        org_id=org.id,
        root_asset_id=asset.id,
        profile="code",
        status=status,
        triggered_by=ScanTrigger.USER,
        started_at=created_at,
        finished_at=finished_at,
        stats={} if revision is None else {"revision": revision},
    )
    scan.created_at = created_at
    session.add(scan)
    session.commit()
    return scan


def _finding(
    session: Session,
    org: Org,
    asset: Asset,
    *,
    rule_id: str = "code.secrets.aws_access_key",
    severity: Severity = Severity.HIGH,
    status: FindingStatus = FindingStatus.OPEN,
    occurrences: list[dict[str, object]] | None = None,
    data: dict[str, object] | None = None,
    title: str = "Hardcoded AWS access key",
    suppressed: bool = False,
    suppression_reason: str | None = None,
) -> UUID:
    payload: dict[str, object] = data if data is not None else {"occurrences": occurrences or []}
    finding = make_finding(
        session,
        org.id,
        asset.id,
        rule_id=rule_id,
        severity=severity,
        status=status,
        title=title,
        location="secret:abcd",
        scanner="code.secrets",
        evidence=((EvidenceKind.RAW, payload),),
        suppressed=suppressed,
        suppression_reason=suppression_reason,
    )
    session.commit()
    return finding.id


def test_list_repositories_counts_open_findings_by_category(db_session: Session) -> None:
    org = _org(db_session)
    repo = _repo(db_session, org)
    _finding(db_session, org, repo)
    _finding(db_session, org, repo, rule_id="code.secrets.other", title="Second key")
    _finding(db_session, org, repo, rule_id="code.secrets.private_key", status=FindingStatus.FIXED)
    _finding(db_session, org, repo, rule_id="code.deps.vulnerable", severity=Severity.MEDIUM)
    _finding(db_session, org, repo, rule_id="dns.email.dmarc_missing", severity=Severity.LOW)

    page = list_repositories(db_session, org.id)

    row = page.items[0]
    assert (page.total, page.pages) == (1, 1)
    assert row.open_findings == 3  # the fixed secret and the DNS rule don't count
    assert row.max_severity is Severity.HIGH
    assert [(item.category.value, item.count) for item in row.categories] == [
        ("secrets", 2),
        ("dependencies", 1),
    ]


def test_list_repositories_reports_the_latest_scan_and_its_revision(
    db_session: Session,
) -> None:
    org = _org(db_session)
    repo = _repo(db_session, org)
    _scan(db_session, org, repo, created_at=T0 - timedelta(days=1))
    newer = _scan(
        db_session,
        org,
        repo,
        status=ScanStatus.RUNNING,
        revision=None,
        created_at=T0,
        finished_at=None,
    )

    row = list_repositories(db_session, org.id).items[0]

    assert (row.last_scan_id, row.last_scan_status) == (newer.id, ScanStatus.RUNNING)
    assert row.last_scan_at == T0
    assert row.revision is None


def test_list_repositories_orders_by_value_and_paginates(db_session: Session) -> None:
    org = _org(db_session)
    for index in range(30):
        _repo(db_session, org, f"upload/repo-{index:02d}")

    first = list_repositories(db_session, org.id)
    second = list_repositories(db_session, org.id, page=2)

    assert (first.total, first.pages, len(first.items)) == (30, 2, 25)
    assert first.items[0].value == "upload/repo-00"
    assert (second.page, len(second.items)) == (2, 5)
    assert second.items[0].value == "upload/repo-25"
    assert list_repositories(db_session, org.id, page=99).page == 2


def test_detail_groups_findings_in_a_fixed_category_order(db_session: Session) -> None:
    org = _org(db_session)
    repo = _repo(db_session, org)
    _finding(db_session, org, repo, rule_id="code.deps.vulnerable", severity=Severity.MEDIUM)
    _finding(db_session, org, repo, rule_id="code.secrets.aws_access_key")
    _finding(db_session, org, repo, rule_id="code.sast.sql_injection", severity=Severity.LOW)

    detail = get_repository(db_session, org.id, repo.id)

    assert [group.category for group in detail.groups] == [
        FindingCategory.SECRETS,
        FindingCategory.DEPENDENCIES,
        FindingCategory.SAST,
    ]
    assert {group.category: group.label for group in detail.groups}[FindingCategory.SECRETS] == (
        "Secrets"
    )
    assert detail.open_findings == 3


def test_detail_reads_file_locations_from_the_newest_evidence(db_session: Session) -> None:
    org = _org(db_session)
    repo = _repo(db_session, org)
    _finding(
        db_session,
        org,
        repo,
        occurrences=[
            {"path": "app/config/prod.py", "line": 12, "test_path": False},
            {"path": "tests/test_config.py", "line": 3, "test_path": True},
        ],
    )

    detail = get_repository(db_session, org.id, repo.id)

    locations = detail.groups[0].findings[0].locations
    assert [(item.path, item.line, item.test_path) for item in locations] == [
        ("app/config/prod.py", 12, False),
        ("tests/test_config.py", 3, True),
    ]
    assert locations[0].href is None  # an upload has no forge to link to


def test_detail_caps_locations_and_keeps_the_total(db_session: Session) -> None:
    org = _org(db_session)
    repo = _repo(db_session, org)
    _finding(
        db_session,
        org,
        repo,
        occurrences=[{"path": f"src/file_{index}.py", "line": index + 1} for index in range(25)],
    )

    detail = get_repository(db_session, org.id, repo.id)

    finding = detail.groups[0].findings[0]
    assert len(finding.locations) == MAX_LOCATIONS
    assert finding.locations_total == 25
    assert finding.locations_truncated is False


def test_detail_reports_when_the_scanner_capped_the_locations(db_session: Session) -> None:
    """The secret scanner caps `occurrences` at 20 and flags it: that list is never complete."""
    org = _org(db_session)
    repo = _repo(db_session, org)
    occurrences = [
        {"path": f"src/file_{index}.py", "line": index + 1} for index in range(MAX_LOCATIONS)
    ]
    _finding(
        db_session,
        org,
        repo,
        data={"occurrences": occurrences, "occurrences_truncated": True},
    )

    detail = get_repository(db_session, org.id, repo.id)

    finding = detail.groups[0].findings[0]
    assert len(finding.locations) == MAX_LOCATIONS
    assert finding.locations_truncated is True


def test_detail_links_github_locations_at_the_scanned_commit(db_session: Session) -> None:
    org = _org(db_session)
    repo = _repo(db_session, org, "github.com/acme/checkout")
    _scan(db_session, org, repo, revision=COMMIT)
    _finding(db_session, org, repo, occurrences=[{"path": "src/main.py", "line": 7}])

    detail = get_repository(db_session, org.id, repo.id)

    location = detail.groups[0].findings[0].locations[0]
    assert detail.repo.revision == repo_revision(COMMIT)
    assert location.href == f"https://github.com/acme/checkout/blob/{COMMIT}/src/main.py#L7"


def test_detail_reads_the_manifest_from_the_scan_observation(db_session: Session) -> None:
    org = _org(db_session)
    repo = _repo(
        db_session,
        org,
        details={
            "upload": {"filename": "checkout.tar.gz"},
            "secrets_scan": {
                "format": "tar.gz",
                "files": 128,
                "total_bytes": 2_097_152,
                "skipped": 2,
                "skipped_sample": [
                    {"path": "vendor/blob.bin", "reason": "unsupported_type"},
                    {"path": "link", "reason": "symlink"},
                ],
            },
            "languages": ["Python", "TypeScript"],
        },
    )
    _scan(db_session, org, repo)

    detail = get_repository(db_session, org.id, repo.id)

    assert detail.repo.uploaded_as == "checkout.tar.gz"
    assert detail.repo.languages == ("Python", "TypeScript")
    assert detail.manifest is not None
    assert (detail.manifest.format, detail.manifest.files) == ("tar.gz", 128)
    assert (detail.manifest.total_bytes, detail.manifest.skipped) == (2_097_152, 2)
    assert detail.manifest.skipped_sample == (
        ("vendor/blob.bin", "unsupported_type"),
        ("link", "symlink"),
    )
    assert detail.manifest.scanned_at == T0


def test_detail_rescan_needs_a_live_snapshot(db_session: Session) -> None:
    org = _org(db_session)
    with_snapshot = _repo(db_session, org, "upload/with-snapshot")
    without = _repo(db_session, org, "upload/expired")
    _artifact(db_session, org, with_snapshot)
    _artifact(db_session, org, without, deleted=True)

    kept = get_repository(db_session, org.id, with_snapshot.id)
    expired = get_repository(db_session, org.id, without.id)

    assert kept.has_snapshot is True
    assert kept.rescan_blocked_reason is None
    assert kept.awaiting_pack_analysis is False
    assert expired.has_snapshot is False
    assert expired.rescan_blocked_reason == (
        "No stored snapshot to rescan; upload the archive again."
    )


def test_detail_blocks_rescan_of_an_archived_repository(db_session: Session) -> None:
    org = _org(db_session)
    repo = _repo(db_session, org, is_active=False)
    _artifact(db_session, org, repo)

    detail = get_repository(db_session, org.id, repo.id)

    assert detail.rescan_blocked_reason == "Archived repositories are not scanned."


def test_detail_blocks_rescan_of_a_fetched_git_pack(db_session: Session) -> None:
    """Fetched snapshots require a fresh fetch and ownership check before reanalysis."""
    org = _org(db_session)
    repo = _repo(
        db_session,
        org,
        "github.com/acme/checkout",
        details={"repo": {"source": "url", "commit_sha": COMMIT}},
    )
    _artifact(db_session, org, repo)
    _scan(db_session, org, repo, revision=COMMIT)

    detail = get_repository(db_session, org.id, repo.id)

    assert detail.has_snapshot is True
    assert detail.awaiting_pack_analysis is True
    assert detail.rescan_blocked_reason == ("Start a new fetch to scan this repository again.")


def test_history_occurrence_links_to_its_own_revision(db_session: Session) -> None:
    org = _org(db_session)
    repo = _repo(db_session, org, "github.com/acme/checkout")
    _scan(db_session, org, repo, revision=COMMIT)
    historical = "cd" * 20
    _finding(
        db_session,
        org,
        repo,
        occurrences=[
            {"path": "settings.py", "line": 3, "commit_sha": historical},
        ],
    )

    detail = get_repository(db_session, org.id, repo.id)

    (location,) = detail.groups[0].findings[0].locations
    assert location.commit_sha == historical
    assert location.href == f"https://github.com/acme/checkout/blob/{historical}/settings.py#L3"


def test_detail_keeps_a_findings_source_suppression(db_session: Session) -> None:
    """`.gitleaksignore` matches keep their open status; the page must still flag them."""
    org = _org(db_session)
    repo = _repo(db_session, org)
    _scan(db_session, org, repo)
    _finding(
        db_session,
        org,
        repo,
        suppressed=True,
        suppression_reason="gitleaksignore",
        occurrences=[{"path": "src/main.py", "line": 7}],
    )

    detail = get_repository(db_session, org.id, repo.id)

    finding = detail.groups[0].findings[0]
    assert (finding.suppressed, finding.suppression_reason) == (True, "gitleaksignore")


def test_detail_reports_a_running_scan(db_session: Session) -> None:
    org = _org(db_session)
    repo = _repo(db_session, org)
    running = _scan(db_session, org, repo, status=ScanStatus.RUNNING, finished_at=None)

    detail = get_repository(db_session, org.id, repo.id)

    assert detail.running_scan_id == running.id
    assert [scan.id for scan in detail.scans] == [running.id]


def test_detail_reads_the_repository_verification_state(db_session: Session) -> None:
    org = _org(db_session)
    repo = _repo(db_session, org, "github.com/acme/checkout")
    db_session.add(
        Verification(
            org_id=org.id,
            asset_id=repo.id,
            method=VerificationMethod.DNS_TXT,
            token="t" * 43,
            status=VerificationStatus.VERIFIED,
            verified_at=T0,
            expires_at=datetime.now(UTC) + timedelta(days=1),
        )
    )
    db_session.commit()

    detail = get_repository(db_session, org.id, repo.id)

    assert detail.repo.verification == "verified"
    assert detail.repo.source.value == "github"


def test_other_orgs_repository_is_not_found(db_session: Session) -> None:
    alice, bob = _org(db_session, "alice"), _org(db_session, "bob")
    repo = _repo(db_session, alice)

    with pytest.raises(AssetNotFound):
        get_repository(db_session, bob.id, repo.id)
    assert list_repositories(db_session, bob.id).items == ()
    assert list_repositories(db_session, alice.id).items[0].id == repo.id


def test_a_domain_at_a_repository_url_is_not_found(db_session: Session) -> None:
    org = _org(db_session)
    domain = record_asset(
        db_session, org.id, AssetType.DOMAIN, "example.com", source=AssetSource.USER
    )
    db_session.commit()

    with pytest.raises(AssetNotFound):
        get_repository(db_session, org.id, domain.id)

    assert list_repositories(db_session, org.id).items == ()


def test_category_order_starts_with_credentials() -> None:
    assert CATEGORY_ORDER[0] is FindingCategory.SECRETS
    assert CATEGORY_ORDER[-1] is FindingCategory.OTHER


def test_detail_marks_the_display_cap_and_keeps_every_category_count(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("attacksurf.services.repo_views.MAX_FINDINGS", 1)
    org = _org(db_session)
    repo = _repo(db_session, org)
    _finding(db_session, org, repo, rule_id="code.secrets.aws_access_key", severity=Severity.HIGH)
    _finding(db_session, org, repo, rule_id="code.deps.vulnerable", severity=Severity.LOW)

    detail = get_repository(db_session, org.id, repo.id)

    assert detail.findings_truncated is True
    groups = {group.category: group for group in detail.groups}
    assert groups[FindingCategory.SECRETS].active_count == 1
    assert [finding.rule_id for finding in groups[FindingCategory.SECRETS].findings] == [
        "code.secrets.aws_access_key"
    ]
    # The cap cut this category out of the list entirely; its heading and count must survive.
    assert groups[FindingCategory.DEPENDENCIES].active_count == 1
    assert groups[FindingCategory.DEPENDENCIES].findings == ()


def test_detail_is_not_truncated_when_every_finding_fits(db_session: Session) -> None:
    org = _org(db_session)
    repo = _repo(db_session, org)
    _finding(db_session, org, repo)

    detail = get_repository(db_session, org.id, repo.id)

    assert detail.findings_truncated is False
    assert detail.groups[0].findings  # the group still renders its finding

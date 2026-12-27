"""Use cases: adding and archiving root domains."""

import threading
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import Engine, delete, select, text
from sqlalchemy.orm import Session

from attacksurf.domain.assets import (
    AssetNotFound,
    AssetSource,
    AssetType,
    DomainAlreadyAdded,
    InvalidAssetValue,
    RelationKind,
)
from attacksurf.domain.findings import (
    Confidence,
    EvidenceKind,
    FindingStatus,
    Severity,
    finding_fingerprint,
)
from attacksurf.domain.ids import uuid7
from attacksurf.domain.scanners import AssetRef, ScanOutput
from attacksurf.domain.scans import JobStatus, ScanScheduleDefault, ScanStatus, ScanTrigger
from attacksurf.domain.verification import VerificationMethod, VerificationStatus
from attacksurf.infra.db.models import (
    Asset,
    AssetRelation,
    AuditLog,
    Evidence,
    Finding,
    FindingObservation,
    Job,
    Org,
    Scan,
    ScanSchedule,
    User,
    Verification,
)
from attacksurf.services.assets import (
    add_root_domain,
    add_url_asset,
    archive_root_domain,
    record_asset,
    record_relation,
)
from attacksurf.services.scan_results import persist_scan_output
from attacksurf.services.scans import load_job_scan


@pytest.fixture
def org(db_session: Session) -> Org:
    org = Org(name="acme", slug="acme")
    db_session.add(org)
    db_session.flush()
    return org


@pytest.fixture
def user(db_session: Session) -> User:
    user = User(email="alice@example.com", password_hash="not-a-real-hash")
    db_session.add(user)
    db_session.flush()
    return user


def _audit(session: Session, org: Org) -> list[tuple[str, str | None, dict[str, object]]]:
    entries = session.scalars(
        select(AuditLog).where(AuditLog.org_id == org.id).order_by(AuditLog.id)
    )
    return [(e.action, e.target_id, e.details) for e in entries]


def _child(session: Session, org: Org, root: Asset, value: str) -> Asset:
    return record_asset(
        session,
        org.id,
        AssetType.SUBDOMAIN,
        value,
        source=AssetSource.DISCOVERED,
        parent_id=root.id,
    )


def _scan(session: Session, root: Asset, status: ScanStatus) -> Scan:
    scan = Scan(
        org_id=root.org_id,
        root_asset_id=root.id,
        profile="dns_passive",
        status=status,
        triggered_by=ScanTrigger.USER,
    )
    session.add(scan)
    session.flush()
    return scan


def _job(session: Session, scan: Scan, status: JobStatus) -> Job:
    job = Job(org_id=scan.org_id, scan_id=scan.id, stage="check", status=status, scanner="fixture")
    session.add(job)
    session.flush()
    return job


def test_add_root_domain_stores_normalized_user_root(db_session: Session, org: Org) -> None:
    asset = add_root_domain(db_session, org.id, " ExAmple.COM. ", actor_id=None)

    assert (asset.type, asset.value, asset.source) == ("domain", "example.com", "user")
    assert (asset.parent_id, asset.is_active) == (None, True)
    assert _audit(db_session, org) == [
        ("asset.root_added", str(asset.id), {"value": "example.com"})
    ]


@pytest.mark.parametrize(("default", "days"), [("weekly", 7), ("daily", 1), ("off", None)])
def test_root_registration_seeds_its_schedule(
    db_session: Session, org: Org, default: ScanScheduleDefault, days: int | None
) -> None:
    before = datetime.now(UTC)

    root = add_root_domain(
        db_session, org.id, "example.com", actor_id=None, scan_default_frequency=default
    )

    schedule = db_session.scalars(
        select(ScanSchedule).where(ScanSchedule.root_asset_id == root.id)
    ).one()
    assert schedule.profile == "dns_scheduled"
    assert schedule.enabled is (days is not None)
    if days is None:
        assert schedule.next_run_at is None
    else:
        assert schedule.frequency == default
        assert schedule.next_run_at is not None
        assert before + timedelta(days=days) <= schedule.next_run_at
        assert schedule.next_run_at < datetime.now(UTC) + timedelta(days=days, minutes=10)


def test_restore_keeps_existing_root_schedule(db_session: Session, org: Org) -> None:
    root_id = add_root_domain(db_session, org.id, "example.com", actor_id=None).id
    original = db_session.scalars(
        select(ScanSchedule).where(ScanSchedule.root_asset_id == root_id)
    ).one()
    old_due = original.next_run_at

    archive_root_domain(db_session, org.id, root_id, actor_id=None)
    add_root_domain(db_session, org.id, "example.com", actor_id=None, scan_default_frequency="off")

    restored = db_session.scalars(
        select(ScanSchedule).where(ScanSchedule.root_asset_id == root_id)
    ).one()
    assert (restored.enabled, restored.frequency, restored.next_run_at) == (True, "weekly", old_due)


def test_root_domain_use_cases_record_the_actor(db_session: Session, org: Org, user: User) -> None:
    asset = add_root_domain(db_session, org.id, "example.com", actor_id=user.id)
    archive_root_domain(db_session, org.id, asset.id, actor_id=user.id)

    entries = db_session.scalars(select(AuditLog).where(AuditLog.org_id == org.id)).all()
    assert [e.actor_user_id for e in entries] == [user.id, user.id]


def test_add_root_domain_accepts_a_subdomain_the_org_controls(
    db_session: Session, org: Org
) -> None:
    asset = add_root_domain(db_session, org.id, "eng.example.co.uk", actor_id=None)

    assert (asset.type, asset.value, asset.parent_id) == ("domain", "eng.example.co.uk", None)


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ("", "Enter a domain name."),
        ("192.0.2.1", "is an IP address"),
        ("localhost", "is not a valid domain name"),
        ("printer.corp", "Internal-only domain names"),
        ("app.internal", "Internal-only domain names"),
        ("co.uk", "known public suffix"),
        ("example.notatld", "known public suffix"),
        ("exa mple.com", "is not a valid domain name"),
    ],
)
def test_add_root_domain_rejects_names_that_cannot_be_scanned(
    db_session: Session, org: Org, raw: str, message: str
) -> None:
    with pytest.raises(InvalidAssetValue, match=message):
        add_root_domain(db_session, org.id, raw, actor_id=None)

    assert db_session.scalars(select(Asset)).all() == []


def test_adding_an_active_root_twice_is_rejected(db_session: Session, org: Org) -> None:
    add_root_domain(db_session, org.id, "example.com", actor_id=None)

    with pytest.raises(DomainAlreadyAdded, match=r"example\.com is already in your assets"):
        add_root_domain(db_session, org.id, "EXAMPLE.com", actor_id=None)


def test_same_domain_in_another_org_is_independent(db_session: Session, org: Org) -> None:
    other = Org(name="globex", slug="globex")
    db_session.add(other)
    db_session.flush()
    add_root_domain(db_session, org.id, "example.com", actor_id=None)

    asset = add_root_domain(db_session, other.id, "example.com", actor_id=None)

    assert asset.org_id == other.id


def test_archive_deactivates_root_and_its_discovered_assets_only(
    db_session: Session, org: Org
) -> None:
    root = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    www = _child(db_session, org, root, "www.example.com")
    other_root = add_root_domain(db_session, org.id, "example.org", actor_id=None)
    other_child = _child(db_session, org, other_root, "www.example.org")

    archived = archive_root_domain(db_session, org.id, root.id, actor_id=None)

    assert archived.id == root.id
    for asset in (root, www):
        db_session.refresh(asset)
        assert not asset.is_active
        assert asset.deactivated_at is not None
    for asset in (other_root, other_child):
        db_session.refresh(asset)
        assert asset.is_active
    assert _audit(db_session, org)[-1] == (
        "asset.root_archived",
        str(root.id),
        {"value": "example.com", "children": 1, "scans_cancelled": 0},
    )


def test_archive_keeps_already_inactive_children_deactivation_time(
    db_session: Session, org: Org
) -> None:
    root = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    gone = _child(db_session, org, root, "old.example.com")
    gone.is_active, gone.deactivated_at = False, gone.last_seen
    db_session.flush()

    archive_root_domain(db_session, org.id, root.id, actor_id=None)

    db_session.refresh(gone)
    assert gone.deactivated_at == gone.last_seen
    assert _audit(db_session, org)[-1][2] == {
        "value": "example.com",
        "children": 0,
        "scans_cancelled": 0,
    }


def test_archiving_an_archived_root_changes_nothing(db_session: Session, org: Org) -> None:
    root = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    archive_root_domain(db_session, org.id, root.id, actor_id=None)
    db_session.refresh(root)
    deactivated_at = root.deactivated_at

    archive_root_domain(db_session, org.id, root.id, actor_id=None)

    db_session.refresh(root)
    assert root.deactivated_at == deactivated_at
    assert [a for a, *_ in _audit(db_session, org)].count("asset.root_archived") == 1


def test_readding_an_archived_root_restores_it_but_not_its_children(
    db_session: Session, org: Org
) -> None:
    root = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    www = _child(db_session, org, root, "www.example.com")
    archive_root_domain(db_session, org.id, root.id, actor_id=None)

    restored = add_root_domain(db_session, org.id, "example.com", actor_id=None)

    db_session.refresh(www)
    assert restored.id == root.id
    assert (restored.is_active, restored.deactivated_at) == (True, None)
    assert not www.is_active  # comes back when a scan sees it again
    assert _audit(db_session, org)[-1][0] == "asset.root_restored"


def test_archive_rejects_discovered_assets(db_session: Session, org: Org) -> None:
    root = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    www = _child(db_session, org, root, "www.example.com")

    with pytest.raises(AssetNotFound):
        archive_root_domain(db_session, org.id, www.id, actor_id=None)


def test_archive_rejects_another_orgs_root(db_session: Session, org: Org) -> None:
    other = Org(name="globex", slug="globex")
    db_session.add(other)
    db_session.flush()
    theirs = add_root_domain(db_session, other.id, "globex.com", actor_id=None)

    with pytest.raises(AssetNotFound):
        archive_root_domain(db_session, org.id, theirs.id, actor_id=None)

    db_session.refresh(theirs)
    assert theirs.is_active


def test_archive_rejects_unknown_ids(db_session: Session, org: Org) -> None:
    with pytest.raises(AssetNotFound):
        archive_root_domain(db_session, org.id, uuid7(), actor_id=None)


@pytest.mark.parametrize("status", [ScanStatus.QUEUED, ScanStatus.RUNNING])
def test_archive_cancels_the_roots_queued_and_running_scans(
    db_session: Session, org: Org, status: ScanStatus
) -> None:
    root = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    scan = _scan(db_session, root, status)
    other_root = add_root_domain(db_session, org.id, "example.org", actor_id=None)
    other = _scan(db_session, other_root, ScanStatus.RUNNING)

    archive_root_domain(db_session, org.id, root.id, actor_id=None)

    db_session.expire_all()
    assert scan.status is ScanStatus.CANCELLED
    assert scan.finished_at is not None
    assert scan.finished_at >= (scan.started_at or scan.created_at)
    assert other.status is ScanStatus.RUNNING


def test_archive_leaves_completed_scans_untouched(db_session: Session, org: Org) -> None:
    root = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    done = _scan(db_session, root, ScanStatus.COMPLETED)

    archive_root_domain(db_session, org.id, root.id, actor_id=None)

    db_session.refresh(done)
    assert done.status is ScanStatus.COMPLETED


def test_archive_cancels_the_unfinished_jobs_of_cancelled_scans(
    db_session: Session, org: Org
) -> None:
    root = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    scan = _scan(db_session, root, ScanStatus.RUNNING)
    queued = _job(db_session, scan, JobStatus.QUEUED)
    running = _job(db_session, scan, JobStatus.RUNNING)
    finished = _job(db_session, scan, JobStatus.COMPLETED)

    archive_root_domain(db_session, org.id, root.id, actor_id=None)

    for job in (queued, running):
        db_session.refresh(job)
        assert job.status is JobStatus.CANCELLED
        assert job.error == "Root domain was archived."
        assert job.finished_at is not None
    db_session.refresh(finished)
    assert finished.status is JobStatus.COMPLETED


def test_archive_audits_each_cancelled_scan(db_session: Session, org: Org) -> None:
    root = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    scan = _scan(db_session, root, ScanStatus.RUNNING)

    archive_root_domain(db_session, org.id, root.id, actor_id=None)

    # Both entries land in one transaction; FKs order them arbitrarily, so compare unordered.
    assert sorted(map(repr, _audit(db_session, org)[-2:])) == sorted(
        map(
            repr,
            [
                (
                    "asset.root_archived",
                    str(root.id),
                    {"value": "example.com", "children": 0, "scans_cancelled": 1},
                ),
                ("scan.cancelled", str(scan.id), {"reason": "root_archived"}),
            ],
        )
    )


def test_archive_without_scans_writes_no_cancellation(db_session: Session, org: Org) -> None:
    root = add_root_domain(db_session, org.id, "example.com", actor_id=None)

    archive_root_domain(db_session, org.id, root.id, actor_id=None)

    assert [action for action, *_ in _audit(db_session, org)] == [
        "asset.root_added",
        "asset.root_archived",
    ]


def test_cancelling_never_sets_finished_before_a_worker_start_time(
    db_engine: Engine,
) -> None:
    """Regression: `now()` is the transaction's start, so a worker that committed `started_at`
    after the archive request began could push `finished_at` before it and roll back the archive.
    """
    with Session(db_engine) as setup:
        org = Org(name="clock", slug="clock")
        setup.add(org)
        setup.flush()
        root = add_root_domain(setup, org.id, "clock.example.com", actor_id=None)
        scan = _scan(setup, root, ScanStatus.QUEUED)
        job = _job(setup, scan, JobStatus.QUEUED)
        setup.commit()
        org_id, root_id, scan_id, job_id = org.id, root.id, scan.id, job.id

    archive = Session(db_engine)
    worker = Session(db_engine)
    try:
        archive.get(Asset, root_id)  # the request's transaction begins now, before the worker
        worker_scan = worker.get(Scan, scan_id)
        worker_job = worker.get(Job, job_id)
        assert worker_scan is not None
        assert worker_job is not None
        # The worker starts the scan and its job later than the archive request began.
        started = worker.execute(text("SELECT clock_timestamp()")).scalar_one()
        worker_scan.status = ScanStatus.RUNNING
        worker_scan.started_at = started
        worker_job.status = JobStatus.RUNNING
        worker_job.started_at = started
        worker.commit()

        archive_root_domain(archive, org_id, root_id, actor_id=None)  # must not violate the check

        archive.expire_all()
        assert archive.get(Scan, scan_id).status == ScanStatus.CANCELLED  # type: ignore[union-attr]
        assert archive.get(Job, job_id).status == JobStatus.CANCELLED  # type: ignore[union-attr]
        rows = archive.execute(
            text(
                "SELECT finished_at >= started_at FROM scans WHERE id = :s"
                " UNION ALL SELECT finished_at >= started_at FROM jobs WHERE id = :j"
            ),
            {"s": scan_id, "j": job_id},
        ).scalars()
        assert all(rows)
    finally:
        archive.rollback()
        worker.rollback()
        archive.close()
        worker.close()
        with Session(db_engine) as cleanup:
            cleanup.execute(delete(AuditLog).where(AuditLog.org_id == org_id))
            cleanup.execute(delete(Job).where(Job.org_id == org_id))
            cleanup.execute(delete(Scan).where(Scan.org_id == org_id))
            cleanup.execute(delete(Asset).where(Asset.org_id == org_id))
            cleanup.execute(delete(Org).where(Org.id == org_id))
            cleanup.commit()


def test_concurrent_archives_of_one_root_do_not_deadlock(db_engine: Engine) -> None:
    """Regression: both archives held the root key-share, then deadlocked upgrading to write.

    Two admins archiving the same root at once must see one archive run and the other find it
    already archived, never a deadlock (the root has no scans here, so nothing else is involved).
    """
    with Session(db_engine) as setup:
        org = Org(name="twice", slug="twice")
        setup.add(org)
        setup.flush()
        root = add_root_domain(setup, org.id, "twice.example.com", actor_id=None)
        setup.commit()
        org_id, root_id = org.id, root.id

    ready = threading.Barrier(2)  # both archive requests are in flight together
    errors: list[BaseException] = []

    def archive() -> None:
        session = Session(db_engine)
        try:
            session.get(Org, org_id)  # the request transaction opens before the archive
            ready.wait(timeout=10)
            archive_root_domain(session, org_id, root_id, actor_id=None)
        except BaseException as exc:
            errors.append(exc)
            session.rollback()
        finally:
            session.close()

    try:
        threads = [threading.Thread(target=archive, daemon=True) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
            assert not thread.is_alive()
        assert errors == [], f"deadlock or failure: {errors}"

        with Session(db_engine) as check:
            archived = check.scalars(
                select(AuditLog).where(AuditLog.action == "asset.root_archived")
            ).all()
            assert len(archived) == 1  # the second archive changed nothing
            assert check.get(Asset, root_id).is_active is False  # type: ignore[union-attr]
    finally:
        with Session(db_engine) as cleanup:
            cleanup.execute(delete(AuditLog).where(AuditLog.org_id == org_id))
            cleanup.execute(delete(Job).where(Job.org_id == org_id))
            cleanup.execute(delete(Scan).where(Scan.org_id == org_id))
            cleanup.execute(delete(Asset).where(Asset.org_id == org_id))
            cleanup.execute(delete(Org).where(Org.id == org_id))
            cleanup.commit()


def _make_finding(
    session: Session,
    org: Org,
    asset: Asset,
    scan: Scan,
    *,
    rule_id: str,
    location: str = "",
    status: FindingStatus = FindingStatus.OPEN,
    severity: Severity = Severity.MEDIUM,
    confidence: Confidence = Confidence.HIGH,
    evidence_digest: str | None = None,
    seen_at: datetime,
    fixed_at: datetime | None = None,
) -> Finding:
    finding = Finding(
        org_id=org.id,
        asset_id=asset.id,
        first_seen_scan_id=scan.id,
        last_seen_scan_id=scan.id,
        rule_id=rule_id,
        fingerprint=finding_fingerprint(org.id, asset.id, rule_id, location),
        location=location,
        title=f"Title {rule_id}",
        description="desc",
        severity=severity,
        confidence=confidence,
        evidence_digest=evidence_digest,
        status=status,
        first_seen=seen_at,
        last_seen=seen_at,
        fixed_at=fixed_at,
    )
    session.add(finding)
    session.flush()
    return finding


def test_add_nested_root_promotes_subdomain_preserving_history(
    db_session: Session, org: Org
) -> None:
    parent = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    scan = _scan(db_session, parent, ScanStatus.COMPLETED)
    sub = _child(db_session, org, parent, "eng.example.com")
    original_id = sub.id
    sub.tags = ["team-eng", "notable"]
    sub.details = {"dns": {"a": ["192.0.2.10"]}, "observed_at": datetime.now(UTC).isoformat()}
    ip = record_asset(db_session, org.id, AssetType.IP, "192.0.2.10", source=AssetSource.DISCOVERED)
    record_relation(db_session, org.id, sub.id, parent.id, RelationKind.SUBDOMAIN_OF)
    record_relation(db_session, org.id, sub.id, ip.id, RelationKind.RESOLVES_TO)
    finding = _make_finding(
        db_session, org, sub, scan, rule_id="dns.records.test", seen_at=datetime.now(UTC)
    )
    ev = Evidence(
        org_id=org.id,
        finding_id=finding.id,
        kind=EvidenceKind.RAW,
        data={"k": "v"},
        captured_at=datetime.now(UTC),
    )
    db_session.add(ev)
    db_session.flush()
    expected_fp = finding.fingerprint

    promoted = add_root_domain(db_session, org.id, "eng.example.com", actor_id=None)

    assert promoted.id == original_id
    assert (promoted.type, promoted.source, promoted.parent_id, promoted.is_active) == (
        AssetType.DOMAIN,
        AssetSource.USER,
        None,
        True,
    )
    assert promoted.tags == ["team-eng", "notable"]
    assert promoted.details["dns"] == {"a": ["192.0.2.10"]}
    sub_count = db_session.scalars(
        select(Asset).where(
            Asset.org_id == org.id,
            Asset.type == AssetType.SUBDOMAIN,
            Asset.value == "eng.example.com",
        )
    ).all()
    assert sub_count == []
    rels = db_session.scalars(
        select(AssetRelation).where(AssetRelation.from_asset_id == promoted.id)
    ).all()
    assert [(r.kind, r.to_asset_id) for r in rels] == [(RelationKind.RESOLVES_TO, ip.id)]
    db_session.refresh(finding)
    assert (finding.asset_id, finding.fingerprint) == (promoted.id, expected_fp)
    audit_entry = db_session.scalars(
        select(AuditLog).where(AuditLog.org_id == org.id, AuditLog.target_id == str(promoted.id))
    ).one()
    assert audit_entry.details == {
        "value": "eng.example.com",
        "enclosing_root": "example.com",
        "promoted": True,
    }


def test_add_nested_root_adopts_subdomains_and_urls_respecting_deeper_roots(
    db_session: Session, org: Org
) -> None:
    parent = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    deep = add_root_domain(db_session, org.id, "dev.eng.example.com", actor_id=None)

    api = _child(db_session, org, parent, "api.eng.example.com")
    record_relation(db_session, org.id, api.id, parent.id, RelationKind.SUBDOMAIN_OF)
    inactive_time = datetime.now(UTC) - timedelta(days=1)
    dead = _child(db_session, org, parent, "old.eng.example.com")
    dead.is_active = False
    dead.deactivated_at = inactive_time
    api_url = record_asset(
        db_session,
        org.id,
        AssetType.URL,
        "https://api.eng.example.com/",
        source=AssetSource.DISCOVERED,
        parent_id=parent.id,
    )
    deep_child = _child(db_session, org, deep, "svc.dev.eng.example.com")
    deep_url = record_asset(
        db_session,
        org.id,
        AssetType.URL,
        "https://svc.dev.eng.example.com/",
        source=AssetSource.DISCOVERED,
        parent_id=deep.id,
    )
    sibling = _child(db_session, org, parent, "www.example.com")
    db_session.flush()

    nested = add_root_domain(db_session, org.id, "eng.example.com", actor_id=None)

    for row in (api, dead, api_url, deep, deep_child, deep_url, sibling):
        db_session.refresh(row)
    assert api.parent_id == nested.id
    assert dead.parent_id == nested.id
    assert dead.is_active is False
    assert dead.deactivated_at == inactive_time
    assert api_url.parent_id == nested.id
    assert deep.parent_id is None
    assert deep_child.parent_id == deep.id
    assert deep_url.parent_id == deep.id
    assert sibling.parent_id == parent.id
    api_edges = db_session.scalars(
        select(AssetRelation).where(
            AssetRelation.from_asset_id == api.id,
            AssetRelation.kind == RelationKind.SUBDOMAIN_OF,
        )
    ).all()
    assert [edge.to_asset_id for edge in api_edges] == [nested.id]


def _seed_rediscovered_nested_root(
    db_session: Session, org: Org
) -> tuple[Asset, Asset, Scan, Scan, Asset, Asset, Finding, Job, Asset]:
    parent = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    nested = add_root_domain(db_session, org.id, "eng.example.com", actor_id=None)
    scan1 = _scan(db_session, nested, ScanStatus.COMPLETED)
    scan2 = _scan(db_session, parent, ScanStatus.COMPLETED)
    t1 = datetime.now(UTC) - timedelta(hours=3)
    t2 = datetime.now(UTC) - timedelta(hours=2)
    t3 = datetime.now(UTC) - timedelta(hours=1)
    nested.tags = ["owner-eng"]
    nested.details = {"dns": {"a": ["192.0.2.1"]}, "observed_at": t1.isoformat()}
    ip = record_asset(db_session, org.id, AssetType.IP, "192.0.2.1", source=AssetSource.DISCOVERED)
    record_relation(db_session, org.id, nested.id, ip.id, RelationKind.RESOLVES_TO, seen_at=t1)
    colliding_dst = _make_finding(
        db_session,
        org,
        nested,
        scan1,
        rule_id="dns.records.colliding",
        status=FindingStatus.FIXED,
        severity=Severity.LOW,
        seen_at=t1,
        fixed_at=t2,
    )
    db_session.add(
        FindingObservation(
            org_id=org.id, scan_id=scan1.id, finding_id=colliding_dst.id, severity=Severity.LOW
        )
    )
    db_session.commit()
    archive_root_domain(db_session, org.id, nested.id, actor_id=None)

    sub = _child(db_session, org, parent, "eng.example.com")
    sub.tags = ["edge", "notable"]
    sub.details = {"dns": {"a": ["192.0.2.2"]}, "observed_at": t3.isoformat()}
    record_relation(db_session, org.id, sub.id, parent.id, RelationKind.SUBDOMAIN_OF, seen_at=t3)
    record_relation(db_session, org.id, sub.id, ip.id, RelationKind.RESOLVES_TO, seen_at=t3)
    colliding_src = _make_finding(
        db_session,
        org,
        sub,
        scan2,
        rule_id="dns.records.colliding",
        status=FindingStatus.OPEN,
        severity=Severity.HIGH,
        seen_at=t3,
    )
    db_session.add_all(
        [
            Evidence(
                org_id=org.id,
                finding_id=colliding_src.id,
                kind=EvidenceKind.RAW,
                data={"merged": True},
                captured_at=t3,
            ),
            FindingObservation(
                org_id=org.id, scan_id=scan1.id, finding_id=colliding_src.id, severity=Severity.HIGH
            ),
            FindingObservation(
                org_id=org.id, scan_id=scan2.id, finding_id=colliding_src.id, severity=Severity.HIGH
            ),
        ]
    )
    unique_src = _make_finding(
        db_session, org, sub, scan2, rule_id="dns.records.unique", seen_at=t3
    )
    sub_job = _job(db_session, scan2, JobStatus.COMPLETED)
    sub_job.asset_id = sub.id
    reclaimed = _child(db_session, org, parent, "api.eng.example.com")
    db_session.commit()
    return nested, sub, scan1, scan2, ip, reclaimed, unique_src, sub_job, parent


def test_restore_nested_root_merges_rediscovered_subdomain_and_findings(
    db_session: Session, org: Org
) -> None:
    nested, sub, scan1, scan2, ip, reclaimed, unique_src, sub_job, _parent = (
        _seed_rediscovered_nested_root(db_session, org)
    )
    sub_id = sub.id

    restored = add_root_domain(db_session, org.id, "eng.example.com", actor_id=None)

    assert restored.id == nested.id
    assert restored.is_active is True
    assert restored.deactivated_by_scan_id is None
    assert restored.tags == ["owner-eng", "edge", "notable"]
    assert restored.details["dns"] == {"a": ["192.0.2.2"]}
    assert db_session.get(Asset, sub_id) is None
    rels = db_session.scalars(
        select(AssetRelation).where(AssetRelation.from_asset_id == restored.id)
    ).all()
    assert [(r.kind, r.to_asset_id) for r in rels] == [(RelationKind.RESOLVES_TO, ip.id)]
    findings = db_session.scalars(select(Finding).where(Finding.asset_id == restored.id)).all()
    by_rule = {f.rule_id: f for f in findings}
    assert set(by_rule) == {"dns.records.colliding", "dns.records.unique"}
    merged = by_rule["dns.records.colliding"]
    assert merged.status is FindingStatus.REGRESSED
    assert merged.fixed_at is None
    assert merged.severity is Severity.HIGH
    assert (
        len(db_session.scalars(select(Evidence).where(Evidence.finding_id == merged.id)).all()) == 1
    )
    obs = db_session.scalars(
        select(FindingObservation).where(FindingObservation.finding_id == merged.id)
    ).all()
    assert {o.scan_id for o in obs} == {scan1.id, scan2.id}
    assert by_rule["dns.records.unique"].id == unique_src.id
    assert by_rule["dns.records.unique"].fingerprint == finding_fingerprint(
        org.id, restored.id, "dns.records.unique", ""
    )
    db_session.refresh(sub_job)
    db_session.refresh(reclaimed)
    assert sub_job.asset_id == restored.id
    assert reclaimed.parent_id == restored.id


def test_restore_nested_root_reopens_suppressed_finding_on_material_change(
    db_session: Session, org: Org
) -> None:
    parent = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    nested = add_root_domain(db_session, org.id, "eng.example.com", actor_id=None)
    scan1 = _scan(db_session, nested, ScanStatus.COMPLETED)
    scan2 = _scan(db_session, parent, ScanStatus.COMPLETED)
    t1 = datetime.now(UTC) - timedelta(hours=2)
    t2 = datetime.now(UTC) - timedelta(hours=1)
    _make_finding(
        db_session,
        org,
        nested,
        scan1,
        rule_id="dns.records.digest",
        status=FindingStatus.ACCEPTED_RISK,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        evidence_digest="old-digest",
        seen_at=t1,
    )
    _make_finding(
        db_session,
        org,
        nested,
        scan1,
        rule_id="dns.records.severity",
        status=FindingStatus.FALSE_POSITIVE,
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        evidence_digest="same",
        seen_at=t1,
    )
    _make_finding(
        db_session,
        org,
        nested,
        scan1,
        rule_id="dns.records.confidence",
        status=FindingStatus.ACCEPTED_RISK,
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        evidence_digest="same",
        seen_at=t1,
    )
    db_session.commit()
    archive_root_domain(db_session, org.id, nested.id, actor_id=None)

    sub = _child(db_session, org, parent, "eng.example.com")
    _make_finding(
        db_session,
        org,
        sub,
        scan2,
        rule_id="dns.records.digest",
        status=FindingStatus.OPEN,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        evidence_digest="new-digest",
        seen_at=t2,
    )
    _make_finding(
        db_session,
        org,
        sub,
        scan2,
        rule_id="dns.records.severity",
        status=FindingStatus.OPEN,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        evidence_digest="same",
        seen_at=t2,
    )
    _make_finding(
        db_session,
        org,
        sub,
        scan2,
        rule_id="dns.records.confidence",
        status=FindingStatus.OPEN,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        evidence_digest="same",
        seen_at=t2,
    )
    db_session.commit()

    restored = add_root_domain(db_session, org.id, "eng.example.com", actor_id=None)

    by_rule = {
        f.rule_id: f
        for f in db_session.scalars(select(Finding).where(Finding.asset_id == restored.id)).all()
    }
    assert by_rule["dns.records.digest"].status is FindingStatus.OPEN
    assert by_rule["dns.records.digest"].evidence_digest == "new-digest"
    assert by_rule["dns.records.severity"].status is FindingStatus.OPEN
    assert by_rule["dns.records.severity"].severity is Severity.HIGH
    assert by_rule["dns.records.confidence"].status is FindingStatus.OPEN
    assert by_rule["dns.records.confidence"].confidence is Confidence.HIGH


def test_restore_nested_root_keeps_suppressed_finding_when_unchanged(
    db_session: Session, org: Org
) -> None:
    parent = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    nested = add_root_domain(db_session, org.id, "eng.example.com", actor_id=None)
    scan1 = _scan(db_session, nested, ScanStatus.COMPLETED)
    scan2 = _scan(db_session, parent, ScanStatus.COMPLETED)
    t1 = datetime.now(UTC) - timedelta(hours=2)
    t2 = datetime.now(UTC) - timedelta(hours=1)
    _make_finding(
        db_session,
        org,
        nested,
        scan1,
        rule_id="dns.records.same",
        status=FindingStatus.ACCEPTED_RISK,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        evidence_digest="same-digest",
        seen_at=t1,
    )
    _make_finding(
        db_session,
        org,
        nested,
        scan1,
        rule_id="dns.records.nobaseline",
        status=FindingStatus.FALSE_POSITIVE,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        evidence_digest=None,
        seen_at=t1,
    )
    _make_finding(
        db_session,
        org,
        nested,
        scan1,
        rule_id="dns.records.both_suppressed",
        status=FindingStatus.ACCEPTED_RISK,
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        evidence_digest="old-digest",
        seen_at=t1,
    )
    db_session.commit()
    archive_root_domain(db_session, org.id, nested.id, actor_id=None)

    sub = _child(db_session, org, parent, "eng.example.com")
    _make_finding(
        db_session,
        org,
        sub,
        scan2,
        rule_id="dns.records.same",
        status=FindingStatus.OPEN,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        evidence_digest="same-digest",
        seen_at=t2,
    )
    _make_finding(
        db_session,
        org,
        sub,
        scan2,
        rule_id="dns.records.nobaseline",
        status=FindingStatus.OPEN,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        evidence_digest="baseline-digest",
        seen_at=t2,
    )
    _make_finding(
        db_session,
        org,
        sub,
        scan2,
        rule_id="dns.records.both_suppressed",
        status=FindingStatus.FALSE_POSITIVE,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        evidence_digest="new-digest",
        seen_at=t2,
    )
    db_session.commit()

    restored = add_root_domain(db_session, org.id, "eng.example.com", actor_id=None)

    by_rule = {
        f.rule_id: f
        for f in db_session.scalars(select(Finding).where(Finding.asset_id == restored.id)).all()
    }
    assert by_rule["dns.records.same"].status is FindingStatus.ACCEPTED_RISK
    assert by_rule["dns.records.nobaseline"].status is FindingStatus.FALSE_POSITIVE
    assert by_rule["dns.records.nobaseline"].evidence_digest == "baseline-digest"
    assert by_rule["dns.records.both_suppressed"].status is FindingStatus.ACCEPTED_RISK


def test_archiving_enclosing_root_leaves_nested_root_active(db_session: Session, org: Org) -> None:
    parent = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    nested = add_root_domain(db_session, org.id, "eng.example.com", actor_id=None)
    nested_child = _child(db_session, org, nested, "api.eng.example.com")
    db_session.commit()

    archive_root_domain(db_session, org.id, parent.id, actor_id=None)

    db_session.refresh(parent)
    db_session.refresh(nested)
    db_session.refresh(nested_child)
    assert parent.is_active is False
    assert nested.is_active is True
    assert nested_child.is_active is True


def test_covering_root_domain_prefers_most_specific_active_root(
    db_session: Session, org: Org
) -> None:
    now = datetime.now(UTC)
    parent = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    db_session.add(
        Verification(
            org_id=org.id,
            asset_id=parent.id,
            method=VerificationMethod.DNS_TXT,
            token="tok",
            status=VerificationStatus.VERIFIED,
            verified_at=now,
            last_checked_at=now,
            recheck_at=now + timedelta(hours=20),
            expires_at=now + timedelta(hours=24),
        )
    )
    nested = add_root_domain(db_session, org.id, "eng.example.com", actor_id=None)

    url = add_url_asset(db_session, org.id, "https://api.eng.example.com/portal", actor_id=None)

    assert url.parent_id == nested.id


def test_overlapping_roots_are_tenant_isolated(db_session: Session, org: Org) -> None:
    other = Org(name="globex", slug="globex")
    db_session.add(other)
    db_session.flush()
    parent_a = add_root_domain(db_session, org.id, "example.com", actor_id=None)
    child_a = _child(db_session, org, parent_a, "api.eng.example.com")
    db_session.flush()

    add_root_domain(db_session, other.id, "eng.example.com", actor_id=None)

    db_session.refresh(child_a)
    assert child_a.parent_id == parent_a.id


def _cleanup_race_org(db_engine: Engine, org_id: object) -> None:
    with Session(db_engine) as cleanup:
        for model in (AuditLog, Job, AssetRelation, Scan, Asset):
            cleanup.execute(delete(model).where(model.org_id == org_id))
        cleanup.execute(delete(Org).where(Org.id == org_id))
        cleanup.commit()


def _seed_race_merge_org(
    db_engine: Engine,
) -> tuple[UUID, UUID, UUID, UUID]:
    with Session(db_engine) as setup:
        org = Org(name="race-merge", slug="race-merge-117")
        setup.add(org)
        setup.flush()
        parent = add_root_domain(setup, org.id, "race-merge.example.com", actor_id=None)
        nested = add_root_domain(setup, org.id, "eng.race-merge.example.com", actor_id=None)
        setup.commit()
        archive_root_domain(setup, org.id, nested.id, actor_id=None)

        sub = _child(setup, org, parent, "eng.race-merge.example.com")
        scan = _scan(setup, parent, ScanStatus.RUNNING)
        job = _job(setup, scan, JobStatus.RUNNING)
        job.asset_id = sub.id
        setup.commit()
        return org.id, nested.id, sub.id, job.id


def test_concurrent_restore_nested_root_and_check_finish_do_not_deadlock(
    db_engine: Engine,
) -> None:
    org_id, nested_id, sub_id, job_id = _seed_race_merge_org(db_engine)
    worker_locked = threading.Event()
    errors: list[BaseException] = []

    def finish_check() -> None:
        with Session(db_engine) as session:
            try:
                _job_row, scan_row = load_job_scan(session, org_id, job_id)
                session.scalars(
                    select(Job).where(Job.org_id == org_id, Job.id == job_id).with_for_update(),
                    execution_options={"populate_existing": True},
                ).one()
                worker_locked.set()
                threading.Event().wait(0.15)
                persist_scan_output(session, scan_row, sub_id, ScanOutput(), discovered_limit=100)
                session.commit()
            except BaseException as exc:
                worker_locked.set()
                errors.append(exc)
                session.rollback()

    def restore_nested() -> None:
        with Session(db_engine) as session:
            try:
                assert worker_locked.wait(timeout=10)
                add_root_domain(session, org_id, "eng.race-merge.example.com", actor_id=None)
            except BaseException as exc:
                errors.append(exc)
                session.rollback()

    try:
        threads = [
            threading.Thread(target=finish_check, daemon=True),
            threading.Thread(target=restore_nested, daemon=True),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
            assert not thread.is_alive()
        assert errors == [], f"deadlock or failure: {errors}"

        with Session(db_engine) as check:
            assert check.get_one(Asset, nested_id).is_active is True
            assert check.get(Asset, sub_id) is None
            assert check.get_one(Job, job_id).asset_id == nested_id
    finally:
        _cleanup_race_org(db_engine, org_id)


def test_concurrent_add_nested_root_and_persist_do_not_deadlock(db_engine: Engine) -> None:
    with Session(db_engine) as setup:
        org = Org(name="race", slug="race-117")
        setup.add(org)
        setup.flush()
        parent = add_root_domain(setup, org.id, "race.example.com", actor_id=None)
        scan = _scan(setup, parent, ScanStatus.RUNNING)
        setup.commit()
        org_id, parent_id, scan_id = org.id, parent.id, scan.id

    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def add_nested() -> None:
        with Session(db_engine) as session:
            try:
                barrier.wait(timeout=10)
                add_root_domain(session, org_id, "eng.race.example.com", actor_id=None)
            except BaseException as exc:
                errors.append(exc)
                session.rollback()

    def persist() -> None:
        with Session(db_engine) as session:
            try:
                loaded_scan = session.get_one(Scan, scan_id)
                barrier.wait(timeout=10)
                persist_scan_output(
                    session,
                    loaded_scan,
                    parent_id,
                    ScanOutput(
                        assets=(
                            AssetRef(type=AssetType.SUBDOMAIN, value="eng.race.example.com"),
                            AssetRef(type=AssetType.SUBDOMAIN, value="api.eng.race.example.com"),
                        )
                    ),
                    discovered_limit=100,
                )
                session.commit()
            except BaseException as exc:
                errors.append(exc)
                session.rollback()

    try:
        threads = [
            threading.Thread(target=add_nested, daemon=True),
            threading.Thread(target=persist, daemon=True),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
            assert not thread.is_alive()
        assert errors == [], f"deadlock or failure: {errors}"

        with Session(db_engine) as check:
            roots = check.scalars(
                select(Asset).where(
                    Asset.org_id == org_id,
                    Asset.type == AssetType.DOMAIN,
                    Asset.value == "eng.race.example.com",
                )
            ).all()
            subs = check.scalars(
                select(Asset).where(
                    Asset.org_id == org_id,
                    Asset.type == AssetType.SUBDOMAIN,
                    Asset.value == "eng.race.example.com",
                )
            ).all()
            assert len(roots) == 1
            assert subs == []
    finally:
        _cleanup_race_org(db_engine, org_id)


def test_concurrent_overlapping_root_adds_adopt_orphan_url_to_nested_root(
    db_engine: Engine,
) -> None:
    for idx in range(3):
        root_name = f"orphan-{idx}.example.com"
        nested_name = f"eng.orphan-{idx}.example.com"
        url_value = f"https://api.eng.orphan-{idx}.example.com/"
        with Session(db_engine) as setup:
            org = Org(name=f"orphan-{idx}", slug=f"orphan-{idx}-117")
            setup.add(org)
            setup.flush()
            url = add_url_asset(setup, org.id, url_value, actor_id=None)
            org_id, url_id = org.id, url.id

        barrier = threading.Barrier(2)
        errors: list[BaseException] = []

        def add_one(
            domain: str,
            oid: UUID = org_id,
            gate: threading.Barrier = barrier,
            errs: list[BaseException] = errors,
        ) -> None:
            with Session(db_engine) as session:
                try:
                    gate.wait(timeout=10)
                    add_root_domain(session, oid, domain, actor_id=None)
                except BaseException as exc:
                    errs.append(exc)
                    session.rollback()

        try:
            threads = [
                threading.Thread(target=add_one, args=(root_name,), daemon=True),
                threading.Thread(target=add_one, args=(nested_name,), daemon=True),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=20)
                assert not thread.is_alive()
            assert errors == [], f"deadlock or failure on iteration {idx}: {errors}"

            with Session(db_engine) as check:
                nested = check.scalars(
                    select(Asset).where(
                        Asset.org_id == org_id,
                        Asset.type == AssetType.DOMAIN,
                        Asset.value == nested_name,
                    )
                ).one()
                assert check.get_one(Asset, url_id).parent_id == nested.id
        finally:
            _cleanup_race_org(db_engine, org_id)

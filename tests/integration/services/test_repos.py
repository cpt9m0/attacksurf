"""Repo archive upload (#87): asset + artifact + queued code scan, cleanup, tenant isolation."""

import hashlib
import io
from datetime import UTC, datetime
from pathlib import Path
from typing import IO
from uuid import UUID

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from attacksurf.domain.artifacts import (
    ArtifactPolicy,
    ArtifactTooLarge,
    StoredArtifact,
    UnsupportedArtifactFormat,
)
from attacksurf.domain.assets import AssetNotFound, AssetSource, AssetType
from attacksurf.domain.jobs import JobTask
from attacksurf.domain.scans import (
    JobStatus,
    ScanAlreadyActive,
    ScanError,
    ScanNotQueued,
    ScanRateLimited,
    ScanStatus,
)
from attacksurf.infra.db.models import Artifact, Asset, AuditLog, Job, Org, Scan
from attacksurf.scanners.profiles import CODE_PROFILE, PROFILES
from attacksurf.services.assets import record_asset
from attacksurf.services.repos import (
    CODE_SCAN_TASK,
    CODE_SCANNERS,
    start_repo_rescan,
    upload_repo_archive,
)
from attacksurf.services.uploads import AssetUpload
from tests.fakes import FakeArtifactStore, FakeQueue

ZIP = (Path(__file__).resolve().parents[2] / "fixtures" / "archives" / "ok.zip").read_bytes()
POLICY = ArtifactPolicy(max_bytes=1024 * 1024, org_quota_bytes=4 * 1024 * 1024, retention_hours=0)


def _org(session: Session, name: str = "acme") -> UUID:
    org = Org(name=name, slug=name)
    session.add(org)
    session.commit()  # the use case rolls back between steps
    return org.id


def _upload(
    session: Session,
    store: FakeArtifactStore,
    org_id: UUID,
    *,
    data: bytes = ZIP,
    filename: str = "My App.zip",
    queue: FakeQueue | None = None,
    policy: ArtifactPolicy = POLICY,
) -> AssetUpload:
    return upload_repo_archive(
        session,
        store,
        policy,
        queue or FakeQueue(session),
        org_id=org_id,
        filename=filename,
        source=io.BytesIO(data),
        actor_id=None,
    )


def test_upload_creates_repo_asset_artifact_and_queued_code_scan(db_session: Session) -> None:
    org_id, store, queue = _org(db_session), FakeArtifactStore(), FakeQueue(db_session)

    upload = _upload(db_session, store, org_id, queue=queue)

    asset = db_session.get_one(Asset, upload.asset_id)
    artifact = db_session.get_one(Artifact, upload.artifact_id)
    scan = db_session.get_one(Scan, upload.scan_id)
    all_jobs = list(db_session.scalars(select(Job).where(Job.scan_id == scan.id)).all())
    analysis_jobs = {row.scanner: row for row in all_jobs if row.stage == "analysis"}
    jobs_by_stage = {row.stage: row for row in all_jobs if row.stage != "analysis"}
    digest = hashlib.sha256(ZIP).hexdigest()
    assert (asset.type, asset.value, asset.source) == (
        AssetType.REPO,
        "upload/my-app",
        AssetSource.USER,
    )
    assert asset.details["upload"] == {"filename": "My App.zip"}
    assert (artifact.asset_id, artifact.sha256, artifact.size_bytes) == (asset.id, digest, len(ZIP))
    assert store.blobs[org_id, artifact.id] == ZIP
    assert (scan.root_asset_id, scan.profile, scan.status) == (
        asset.id,
        CODE_PROFILE,
        ScanStatus.QUEUED,
    )
    assert scan.stats == {"revision": digest, "artifact_id": str(artifact.id)}
    assert {row.stage for row in all_jobs} == {"analysis", "diff", "finalize", "failure"}
    assert set(analysis_jobs) == set(CODE_SCANNERS)
    assert [
        (analysis_jobs[name].stage, analysis_jobs[name].status, analysis_jobs[name].asset_id)
        for name in CODE_SCANNERS
    ] == [("analysis", JobStatus.QUEUED, asset.id) for _ in CODE_SCANNERS]
    # Sent only after everything was committed: a worker must find the rows.
    assert len(queue.workflows) == 1
    header, tail, error, committed = queue.workflows[0]
    assert header == ()
    assert tail == (
        *(JobTask(CODE_SCAN_TASK, org_id, analysis_jobs[name].id) for name in CODE_SCANNERS),
        JobTask("passive.diff", org_id, jobs_by_stage["diff"].id),
        JobTask("passive.finalize", org_id, jobs_by_stage["finalize"].id),
    )
    assert error == JobTask("passive.fail_scan", org_id, jobs_by_stage["failure"].id)
    assert committed is True


def test_code_profile_stays_out_of_public_profiles() -> None:
    assert CODE_PROFILE not in PROFILES
    assert CODE_SCAN_TASK.startswith("analysis.")


def test_upload_is_audited_with_ids_digest_and_size(db_session: Session) -> None:
    org_id = _org(db_session)

    upload = _upload(db_session, FakeArtifactStore(), org_id)

    entry = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "repo.archive_uploaded")
    ).one()
    assert (entry.org_id, entry.target_type, entry.target_id) == (
        org_id,
        "asset",
        str(upload.asset_id),
    )
    assert entry.details == {
        "artifact_id": str(upload.artifact_id),
        "scan_id": str(upload.scan_id),
        "sha256": hashlib.sha256(ZIP).hexdigest(),
        "size_bytes": len(ZIP),
    }


def test_uploading_the_same_name_again_adds_a_version_to_the_same_asset(
    db_session: Session,
) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()

    first = _upload(db_session, store, org_id)
    second = _upload(db_session, store, org_id, filename="my-app.tar.gz")

    assert second.asset_id == first.asset_id
    assert second.artifact_id != first.artifact_id
    assert len(db_session.scalars(select(Scan)).all()) == 2


@pytest.mark.parametrize("data", [b"", b"MZ\x90\x00 not an archive", b"plain text"])
def test_upload_that_is_not_an_archive_is_rejected_before_anything_is_stored(
    db_session: Session, data: bytes
) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()

    with pytest.raises(UnsupportedArtifactFormat):
        _upload(db_session, store, org_id, data=data)

    assert store.put_limits == []
    assert db_session.scalars(select(Asset)).all() == []


def test_upload_that_fails_in_storage_stores_nothing(db_session: Session) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    tiny = ArtifactPolicy(max_bytes=8, org_quota_bytes=1024, retention_hours=0)

    with pytest.raises(ArtifactTooLarge):
        _upload(db_session, store, org_id, policy=tiny)

    assert db_session.scalars(select(Artifact)).all() == []
    assert db_session.scalars(select(Scan)).all() == []
    assert store.blobs == {}


def test_failed_upload_never_removes_a_concurrent_upload_of_the_same_name(
    db_session: Session,
) -> None:
    """Regression: the failed upload used to delete "its" asset, and with it the other
    upload's artifact row and scan, leaving that upload's file orphaned in the store."""
    org_id = _org(db_session)
    finished: list[AssetUpload] = []
    calls: list[UUID] = []

    class Interleaved(FakeArtifactStore):
        def put(
            self, org_id: UUID, artifact_id: UUID, source: IO[bytes], *, max_bytes: int
        ) -> StoredArtifact:
            calls.append(artifact_id)
            if len(calls) == 1:  # while the first upload streams, a second one completes
                finished.append(_upload(db_session, self, org_id))
                raise ArtifactTooLarge("The artifact is larger than the allowed size.")
            return super().put(org_id, artifact_id, source, max_bytes=max_bytes)

    store = Interleaved()

    with pytest.raises(ArtifactTooLarge):
        _upload(db_session, store, org_id)

    (other,) = finished
    assert db_session.get(Asset, other.asset_id) is not None
    assert db_session.get(Artifact, other.artifact_id) is not None
    assert db_session.get_one(Scan, other.scan_id).status == ScanStatus.QUEUED
    assert set(store.blobs) == {(org_id, other.artifact_id)}


def test_failed_upload_in_one_org_leaves_the_same_name_in_another_org_alone(
    db_session: Session,
) -> None:
    store = FakeArtifactStore()
    acme, other = _org(db_session, "acme"), _org(db_session, "other")
    mine = _upload(db_session, store, acme)
    tiny = ArtifactPolicy(max_bytes=8, org_quota_bytes=1024, retention_hours=0)

    with pytest.raises(ArtifactTooLarge):
        _upload(db_session, store, other, policy=tiny)

    assert db_session.get_one(Asset, mine.asset_id).org_id == acme
    assert db_session.get(Artifact, mine.artifact_id) is not None
    assert db_session.scalars(select(Artifact).where(Artifact.org_id == other)).all() == []


@pytest.mark.parametrize(
    ("filename", "shown"),
    [
        ("a\x00b\x1f.zip", "ab.zip"),  # Postgres rejects NUL in JSONB: this used to be a 500
        ("C:\\Users\\me\\src/../My App.zip", "My App.zip"),
        ("n" * 300 + ".zip", "n" * 255),
    ],
)
def test_original_file_name_is_kept_without_path_or_control_characters_and_bounded(
    db_session: Session, filename: str, shown: str
) -> None:
    org_id = _org(db_session)

    upload = _upload(db_session, FakeArtifactStore(), org_id, filename=filename)

    assert db_session.get_one(Asset, upload.asset_id).details["upload"] == {"filename": shown}


def test_enqueue_failure_fails_the_scan_and_deletes_the_artifact(db_session: Session) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()

    with pytest.raises(ScanNotQueued):
        _upload(db_session, store, org_id, queue=FakeQueue(db_session, fail=True))

    scan = db_session.scalars(select(Scan)).one()
    artifact = db_session.scalars(select(Artifact)).one()
    assert scan.status == ScanStatus.FAILED
    assert artifact.deleted_at is not None
    assert store.blobs == {}


def test_uploads_of_the_same_name_in_two_orgs_stay_separate(db_session: Session) -> None:
    store = FakeArtifactStore()
    acme, other = _org(db_session, "acme"), _org(db_session, "other")

    mine = _upload(db_session, store, acme)
    theirs = _upload(db_session, store, other)

    assert mine.asset_id != theirs.asset_id
    for org_id, upload in ((acme, mine), (other, theirs)):
        assert db_session.get_one(Asset, upload.asset_id).org_id == org_id
        assert db_session.get_one(Artifact, upload.artifact_id).org_id == org_id
        assert db_session.get_one(Scan, upload.scan_id).org_id == org_id
        assert set(store.blobs) >= {(org_id, upload.artifact_id)}


def _finish_scan(session: Session, scan_id: UUID) -> None:
    """Make the upload's scan terminal, the state a rescan starts from."""
    now = datetime.now(UTC)
    scan = session.get_one(Scan, scan_id)
    scan.status = ScanStatus.COMPLETED
    scan.started_at = scan.started_at or now
    scan.finished_at = now
    session.commit()


def _rescan(
    session: Session,
    org_id: UUID,
    asset_id: UUID,
    *,
    queue: FakeQueue | None = None,
    max_starts_per_hour: int | None = None,
) -> Scan:
    return start_repo_rescan(
        session,
        queue or FakeQueue(session),
        org_id=org_id,
        asset_id=asset_id,
        actor_id=None,
        max_starts_per_hour=max_starts_per_hour,
    )


def test_rescan_queues_a_new_code_scan_of_the_stored_snapshot(db_session: Session) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload = _upload(db_session, store, org_id)
    _finish_scan(db_session, upload.scan_id)
    queue = FakeQueue(db_session)

    scan = _rescan(db_session, org_id, upload.asset_id, queue=queue)

    artifact = db_session.get_one(Artifact, upload.artifact_id)
    all_jobs = list(db_session.scalars(select(Job).where(Job.scan_id == scan.id)).all())
    analysis_jobs = {row.scanner: row for row in all_jobs if row.stage == "analysis"}
    jobs_by_stage = {row.stage: row for row in all_jobs if row.stage != "analysis"}
    assert (scan.root_asset_id, scan.profile, scan.status) == (
        upload.asset_id,
        CODE_PROFILE,
        ScanStatus.QUEUED,
    )
    assert scan.stats == {"revision": artifact.sha256, "artifact_id": str(artifact.id)}
    assert {row.stage for row in all_jobs} == {"analysis", "diff", "finalize", "failure"}
    assert set(analysis_jobs) == set(CODE_SCANNERS)
    assert [
        (analysis_jobs[name].stage, analysis_jobs[name].status, analysis_jobs[name].asset_id)
        for name in CODE_SCANNERS
    ] == [("analysis", JobStatus.QUEUED, upload.asset_id) for _ in CODE_SCANNERS]
    header, tail, error, committed = queue.workflows[0]
    assert header == ()
    assert tail == (
        *(JobTask(CODE_SCAN_TASK, org_id, analysis_jobs[name].id) for name in CODE_SCANNERS),
        JobTask("passive.diff", org_id, jobs_by_stage["diff"].id),
        JobTask("passive.finalize", org_id, jobs_by_stage["finalize"].id),
    )
    assert error == JobTask("passive.fail_scan", org_id, jobs_by_stage["failure"].id)
    assert committed is True
    audit_row = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "repo.rescan_requested")
    ).one()
    assert (audit_row.target_type, audit_row.target_id) == ("scan", str(scan.id))


def test_rescan_refuses_while_a_scan_of_the_repository_is_active(db_session: Session) -> None:
    org_id = _org(db_session)
    upload = _upload(db_session, FakeArtifactStore(), org_id)

    with pytest.raises(ScanAlreadyActive) as raised:
        _rescan(db_session, org_id, upload.asset_id)

    assert raised.value.scan_id == upload.scan_id
    assert len(db_session.scalars(select(Scan)).all()) == 1


def test_rescan_refuses_without_a_live_snapshot(db_session: Session) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload = _upload(db_session, store, org_id)
    _finish_scan(db_session, upload.scan_id)
    artifact = db_session.get_one(Artifact, upload.artifact_id)
    artifact.deleted_at = datetime.now(UTC)
    artifact.key_envelope = None
    db_session.commit()

    with pytest.raises(ScanError, match="No stored snapshot"):
        _rescan(db_session, org_id, upload.asset_id)

    assert len(db_session.scalars(select(Scan)).all()) == 1


def test_rescan_refuses_an_archived_repository(db_session: Session) -> None:
    org_id = _org(db_session)
    upload = _upload(db_session, FakeArtifactStore(), org_id)
    _finish_scan(db_session, upload.scan_id)
    asset = db_session.get_one(Asset, upload.asset_id)
    asset.is_active = False
    asset.deactivated_at = datetime.now(UTC)
    db_session.commit()

    with pytest.raises(ScanError, match="Archived"):
        _rescan(db_session, org_id, upload.asset_id)


def test_rescan_refuses_a_repository_fetched_as_a_git_pack(db_session: Session) -> None:
    """A fetch stores a pack, which the archive analyzer rejects: queueing it could only fail."""
    org_id, store = _org(db_session), FakeArtifactStore()
    upload = _upload(db_session, store, org_id)
    _finish_scan(db_session, upload.scan_id)
    asset = db_session.get_one(Asset, upload.asset_id)
    # Exactly what `repo_fetches._commit_fetch` records once the pack is stored.
    asset.details = {
        "repo": {
            "source": "url",
            "host": "github.com",
            "path": "acme/checkout",
            "commit_sha": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
            "ref": "refs/heads/main",
        }
    }
    db_session.commit()

    with pytest.raises(ScanError, match="Fetched repositories can't be rescanned yet"):
        _rescan(db_session, org_id, upload.asset_id)

    scans = db_session.scalars(select(Scan).where(Scan.root_asset_id == upload.asset_id)).all()
    assert [scan.status for scan in scans] == [ScanStatus.COMPLETED]


def test_rescan_is_scoped_to_the_org_and_to_repositories(db_session: Session) -> None:
    acme, other = _org(db_session, "acme"), _org(db_session, "other")
    upload = _upload(db_session, FakeArtifactStore(), acme)
    _finish_scan(db_session, upload.scan_id)
    domain = record_asset(
        db_session, acme, AssetType.DOMAIN, "acme.example", source=AssetSource.USER
    )
    db_session.commit()

    with pytest.raises(AssetNotFound):
        _rescan(db_session, other, upload.asset_id)
    with pytest.raises(AssetNotFound):
        _rescan(db_session, acme, domain.id)
    assert _rescan(db_session, acme, upload.asset_id).root_asset_id == upload.asset_id


def test_rescan_starts_over_the_hourly_quota(db_session: Session) -> None:
    org_id = _org(db_session)
    upload = _upload(db_session, FakeArtifactStore(), org_id)
    _finish_scan(db_session, upload.scan_id)

    with pytest.raises(ScanRateLimited):
        _rescan(db_session, org_id, upload.asset_id, max_starts_per_hour=1)


def test_rescan_fails_the_scan_when_the_broker_refuses(db_session: Session) -> None:
    org_id = _org(db_session)
    upload = _upload(db_session, FakeArtifactStore(), org_id)
    _finish_scan(db_session, upload.scan_id)

    with pytest.raises(ScanNotQueued):
        _rescan(db_session, org_id, upload.asset_id, queue=FakeQueue(db_session, fail=True))

    scans = db_session.scalars(select(Scan).where(Scan.root_asset_id == upload.asset_id)).all()
    assert sorted(scan.status.value for scan in scans) == ["completed", "failed"]

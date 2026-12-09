"""Integration tests for add_repo_url, run_repo_fetch, and fetch.repository (#88)."""

import secrets
from collections.abc import Callable
from pathlib import Path
from uuid import UUID

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from attacksurf.domain.artifacts import ArtifactKind, ArtifactPolicy
from attacksurf.domain.assets import AssetType, InvalidAssetValue
from attacksurf.domain.git_fetch import (
    GIT_UPLOAD_PACK_ADVERTISEMENT_CT,
    GIT_UPLOAD_PACK_RESULT_CT,
    FetchGrant,
    GitFetchError,
    GitFetchResult,
    GitFetchTransientError,
    GitRepoTarget,
)
from attacksurf.domain.jobs import JobTask, TransientJobError
from attacksurf.domain.scanners import AssetRef
from attacksurf.domain.scans import JobStatus, ScanNotQueued, ScanStatus
from attacksurf.infra.crypto import EnvelopeCipher
from attacksurf.infra.db.models import Artifact, Asset, AuditLog, Job, Org, Scan, User
from attacksurf.infra.git_fetcher import DulwichGitFetcher
from attacksurf.infra.storage import LocalArtifactStore
from attacksurf.services import repo_fetches, repos
from attacksurf.workers import runtime
from attacksurf.workers.tasks import fetch as fetch_task
from tests.fakes import FakeQueue
from tests.helpers import make_settings
from tests.unit.infra.test_git_fetcher import (
    FIXTURES,
    GITHUB_SHA,
    SUBMODULE_SHA,
    _FixtureGitTransport,
)


class _FixtureFetchGate:
    def __init__(self, responses: list[tuple[bytes, str | None]]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[AssetRef, str | None]] = []
        self.transports: list[_FixtureGitTransport] = []

    def check_fetch(
        self,
        asset: AssetRef,
        *,
        authorization: str | None = None,
        max_body_bytes: int = 256 * 1024 * 1024,
        total_timeout_seconds: float = 180.0,
        stall_timeout_seconds: float = 30.0,
    ) -> FetchGrant:
        del max_body_bytes, total_timeout_seconds, stall_timeout_seconds
        self.calls.append((asset, authorization))
        host, path = asset.value.split("/", 1)
        transport = _FixtureGitTransport(self._responses)
        self.transports.append(transport)
        return FetchGrant(target=GitRepoTarget(host=host, path=path), transport=transport)


def _org_and_user(session: Session) -> tuple[Org, User]:
    org = Org(name="Acme", slug="acme")
    user = User(email="alice@acme.test", password_hash="x")
    session.add_all([org, user])
    session.flush()
    return org, user


def _make_store(tmp_path: Path) -> tuple[LocalArtifactStore, Path]:
    store_root = tmp_path / "artifacts"
    staging_root = tmp_path / "staging"
    cipher = EnvelopeCipher(secrets.token_bytes(32), purpose=b"artifacts")
    return LocalArtifactStore(store_root, staging_root, cipher), store_root


def _policy() -> ArtifactPolicy:
    return ArtifactPolicy(
        max_bytes=16 * 1024 * 1024,
        org_quota_bytes=64 * 1024 * 1024,
        retention_hours=24,
    )


def _github_v2_responses() -> list[tuple[bytes, str | None]]:
    return [
        ((FIXTURES / "github_v2_info_refs.bin").read_bytes(), GIT_UPLOAD_PACK_ADVERTISEMENT_CT),
        ((FIXTURES / "github_v2_ls_refs.bin").read_bytes(), GIT_UPLOAD_PACK_RESULT_CT),
        ((FIXTURES / "github_v2_fetch.bin").read_bytes(), GIT_UPLOAD_PACK_RESULT_CT),
    ]


def _submodule_v2_responses() -> list[tuple[bytes, str | None]]:
    return [
        ((FIXTURES / "submodule_v2_info_refs.bin").read_bytes(), GIT_UPLOAD_PACK_ADVERTISEMENT_CT),
        ((FIXTURES / "submodule_v2_ls_refs.bin").read_bytes(), GIT_UPLOAD_PACK_RESULT_CT),
        ((FIXTURES / "submodule_v2_fetch.bin").read_bytes(), GIT_UPLOAD_PACK_RESULT_CT),
    ]


def test_add_repo_url_creates_asset_scan_job_and_audits(db_session: Session) -> None:
    org, user = _org_and_user(db_session)
    queue = FakeQueue(db_session)

    added = repos.add_repo_url(
        db_session,
        queue,
        org_id=org.id,
        raw_url="https://GitHub.com/octocat/Hello-World.git",
        ref="refs/heads/master",
        actor_id=user.id,
    )

    assert added.asset_value == "github.com/octocat/Hello-World"
    asset = db_session.get(Asset, added.asset_id)
    assert asset is not None
    assert asset.type == AssetType.REPO
    assert asset.value == "github.com/octocat/Hello-World"
    scan = db_session.get(Scan, added.scan_id)
    assert scan is not None
    assert scan.status == ScanStatus.QUEUED
    assert scan.profile == "code"
    assert scan.stats == {"repo_fetch": {"ref": "refs/heads/master", "source": "url"}}
    job = db_session.get(Job, added.job_id)
    assert job is not None
    assert job.stage == "fetch"
    assert job.status == JobStatus.QUEUED
    assert queue.sent == [("fetch.repository", org.id, added.job_id, True)]
    audit = db_session.scalars(select(AuditLog).where(AuditLog.action == "repo.url_added")).one()
    assert audit.details["value"] == "github.com/octocat/Hello-World"
    assert audit.details["ref"] == "refs/heads/master"


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://github.com/octocat/Hello-World",
        "https://user:pass@github.com/octocat/Hello-World",
        "https://127.0.0.1/octocat/Hello-World",
        "https://169.254.169.254/latest/meta-data",
        "https://bitbucket.org/octocat/Hello-World",
        "https://evil.github.com/octocat/Hello-World",
        "https://github.com/octocat/../other",
    ],
)
def test_add_repo_url_rejects_disallowed_or_private_urls(db_session: Session, bad_url: str) -> None:
    org, user = _org_and_user(db_session)
    queue = FakeQueue(db_session)

    with pytest.raises(InvalidAssetValue):
        repos.add_repo_url(db_session, queue, org_id=org.id, raw_url=bad_url, actor_id=user.id)
    assert queue.sent == []


def test_add_repo_url_marks_scan_failed_when_broker_refuses(db_session: Session) -> None:
    org, user = _org_and_user(db_session)
    queue = FakeQueue(db_session, fail=True)

    with pytest.raises(ScanNotQueued):
        repos.add_repo_url(
            db_session,
            queue,
            org_id=org.id,
            raw_url="https://github.com/octocat/Hello-World",
            actor_id=user.id,
        )
    scan = db_session.scalars(select(Scan).where(Scan.org_id == org.id)).one()
    job = db_session.scalars(select(Job).where(Job.org_id == org.id)).one()
    assert scan.status == ScanStatus.FAILED
    assert job.status == JobStatus.FAILED


def test_run_repo_fetch_encrypts_pack_and_records_commit_sha(
    db_session: Session, tmp_path: Path
) -> None:
    org, user = _org_and_user(db_session)
    added = repos.add_repo_url(
        db_session,
        FakeQueue(db_session),
        org_id=org.id,
        raw_url="https://github.com/octocat/Hello-World",
        actor_id=user.id,
    )
    store, store_root = _make_store(tmp_path)
    gate = _FixtureFetchGate(_github_v2_responses())

    record = repo_fetches.run_repo_fetch(
        db_session,
        org.id,
        added.job_id,
        gate=gate,
        store=store,
        policy=_policy(),
        fetcher=DulwichGitFetcher(),
        depth=50,
        timeout_seconds=180.0,
        retry_allowed=False,
    )

    assert record is not None
    assert record.commit_sha == GITHUB_SHA
    assert record.resolved_ref == "refs/heads/master"

    artifact = db_session.get(Artifact, record.artifact_id)
    assert artifact is not None
    assert artifact.kind == ArtifactKind.REPO
    assert artifact.asset_id == added.asset_id
    assert artifact.deleted_at is None
    assert artifact.size_bytes > 100

    # Ciphertext on disk is encrypted, and decrypted bytes are the exact PACK stream.
    ciphertext_path = store_root / artifact.storage_key
    assert ciphertext_path.is_file()
    assert b"PACK" not in ciphertext_path.read_bytes()[:32]
    plaintext = b"".join(store.open(org.id, artifact.id, artifact.key_envelope or b""))
    assert plaintext.startswith(b"PACK")
    assert len(plaintext) == artifact.size_bytes

    scan = db_session.get(Scan, added.scan_id)
    assert scan is not None
    assert scan.status == ScanStatus.COMPLETED
    assert scan.stats is not None
    assert scan.stats["artifact_id"] == str(artifact.id)
    assert scan.stats["artifact_format"] == "git_pack"
    assert scan.stats["commit_sha"] == GITHUB_SHA
    assert scan.stats["revision"] == GITHUB_SHA
    assert scan.stats["ref"] == "refs/heads/master"
    assert scan.stats["history_depth"] == 50

    asset = db_session.get(Asset, added.asset_id)
    assert asset is not None
    assert asset.details["repo"]["commit_sha"] == GITHUB_SHA
    assert asset.details["repo"]["ref"] == "refs/heads/master"

    job = db_session.get(Job, added.job_id)
    assert job is not None
    assert job.status == JobStatus.COMPLETED

    audit = db_session.scalars(select(AuditLog).where(AuditLog.action == "repo.fetched")).one()
    assert audit.details["commit_sha"] == GITHUB_SHA
    assert audit.details["artifact_id"] == str(artifact.id)


def test_run_repo_fetch_with_submodule_and_lfs_never_follows_extra_urls(
    db_session: Session, tmp_path: Path
) -> None:
    org, user = _org_and_user(db_session)
    added = repos.add_repo_url(
        db_session,
        FakeQueue(db_session),
        org_id=org.id,
        raw_url="https://github.com/acme/with-submodule",
        actor_id=user.id,
    )
    store, _ = _make_store(tmp_path)
    gate = _FixtureFetchGate(_submodule_v2_responses())

    record = repo_fetches.run_repo_fetch(
        db_session,
        org.id,
        added.job_id,
        gate=gate,
        store=store,
        policy=_policy(),
        fetcher=DulwichGitFetcher(),
        depth=50,
        timeout_seconds=180.0,
        retry_allowed=False,
    )

    assert record is not None
    assert record.commit_sha == SUBMODULE_SHA
    assert {url for _, url, _, _ in gate.transports[0].calls} == {
        "https://github.com/acme/with-submodule.git/info/refs?service=git-upload-pack",
        "https://github.com/acme/with-submodule.git/git-upload-pack",
    }


def test_run_repo_fetch_deletes_partial_data_on_mid_stream_timeout_or_stall(
    db_session: Session, tmp_path: Path
) -> None:
    org, user = _org_and_user(db_session)
    added = repos.add_repo_url(
        db_session,
        FakeQueue(db_session),
        org_id=org.id,
        raw_url="https://github.com/octocat/Hello-World",
        actor_id=user.id,
    )
    store, store_root = _make_store(tmp_path)
    gate = _FixtureFetchGate([])

    class _AbortingFetcher:
        def fetch(
            self,
            grant: FetchGrant,
            *,
            ref: str | None,
            depth: int,
            write_pack: Callable[[bytes], int],
        ) -> GitFetchResult:
            del grant, ref, depth
            # Stream partial pack bytes, then simulate a wall-clock timeout mid-pack.
            write_pack(b"PACK\x00\x00\x00\x02partial-bytes")
            raise GitFetchError("Repository fetch timed out.")

    record = repo_fetches.run_repo_fetch(
        db_session,
        org.id,
        added.job_id,
        gate=gate,
        store=store,
        policy=_policy(),
        fetcher=_AbortingFetcher(),
        depth=50,
        timeout_seconds=180.0,
        retry_allowed=False,
    )

    assert record is None
    # Zero artifacts in DB and zero partial ciphertext/temp files left in store_root!
    assert db_session.scalars(select(Artifact).where(Artifact.org_id == org.id)).all() == []
    leftover = [p for p in store_root.rglob("*") if p.is_file()] if store_root.exists() else []
    assert leftover == []
    scan = db_session.get(Scan, added.scan_id)
    job = db_session.get(Job, added.job_id)
    assert scan is not None
    assert scan.status == ScanStatus.FAILED
    assert job is not None
    assert job.status == JobStatus.FAILED


def test_run_repo_fetch_retries_transient_stall_and_cleans_partial_data(
    db_session: Session, tmp_path: Path
) -> None:
    org, user = _org_and_user(db_session)
    added = repos.add_repo_url(
        db_session,
        FakeQueue(db_session),
        org_id=org.id,
        raw_url="https://github.com/octocat/Hello-World",
        actor_id=user.id,
    )
    store, store_root = _make_store(tmp_path)
    gate = _FixtureFetchGate([])

    class _StallingFetcher:
        def fetch(
            self,
            grant: FetchGrant,
            *,
            ref: str | None,
            depth: int,
            write_pack: Callable[[bytes], int],
        ) -> GitFetchResult:
            del grant, ref, depth
            write_pack(b"PACK\x00\x00\x00\x02partial")
            raise GitFetchTransientError("Repository fetch stalled waiting for data.")

    with pytest.raises(TransientJobError, match="stalled"):
        repo_fetches.run_repo_fetch(
            db_session,
            org.id,
            added.job_id,
            gate=gate,
            store=store,
            policy=_policy(),
            fetcher=_StallingFetcher(),
            depth=50,
            timeout_seconds=180.0,
            retry_allowed=True,
        )

    assert db_session.scalars(select(Artifact).where(Artifact.org_id == org.id)).all() == []
    leftover = [p for p in store_root.rglob("*") if p.is_file()] if store_root.exists() else []
    assert leftover == []


def test_run_repo_fetch_passes_authorization_seam_without_persisting_it(
    db_session: Session, tmp_path: Path
) -> None:
    org, user = _org_and_user(db_session)
    added = repos.add_repo_url(
        db_session,
        FakeQueue(db_session),
        org_id=org.id,
        raw_url="https://github.com/octocat/Hello-World",
        actor_id=user.id,
    )
    store, _ = _make_store(tmp_path)
    gate = _FixtureFetchGate(_github_v2_responses())
    secret_header = "Basic eC1hY2Nlc3MtdG9rZW46Z2hzX3NlY3JldA=="

    def _auth_provider(org_id: UUID, asset: AssetRef) -> str | None:
        del org_id, asset
        return secret_header

    record = repo_fetches.run_repo_fetch(
        db_session,
        org.id,
        added.job_id,
        gate=gate,
        store=store,
        policy=_policy(),
        fetcher=DulwichGitFetcher(),
        depth=50,
        timeout_seconds=180.0,
        retry_allowed=False,
        authorization_provider=_auth_provider,
    )

    assert record is not None
    assert gate.calls[0][1] == secret_header
    # Ensure secret header never landed in Asset, Scan, Job, or AuditLog.
    scan = db_session.get(Scan, added.scan_id)
    asset = db_session.get(Asset, added.asset_id)
    audits = db_session.scalars(select(AuditLog).where(AuditLog.org_id == org.id)).all()
    persisted = (
        scan.stats if scan else None,
        asset.details if asset else None,
        [a.details for a in audits],
    )
    assert secret_header not in repr(persisted)


def test_run_repo_fetch_fails_scan_and_deletes_artifact_on_commit_error(
    db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    org, user = _org_and_user(db_session)
    added = repos.add_repo_url(
        db_session,
        FakeQueue(db_session),
        org_id=org.id,
        raw_url="https://github.com/octocat/Hello-World",
        actor_id=user.id,
    )
    store, store_root = _make_store(tmp_path)
    gate = _FixtureFetchGate(_github_v2_responses())

    def _boom(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise RuntimeError("db commit failed")

    monkeypatch.setattr(repo_fetches, "_commit_fetch", _boom)

    record = repo_fetches.run_repo_fetch(
        db_session,
        org.id,
        added.job_id,
        gate=gate,
        store=store,
        policy=_policy(),
        fetcher=DulwichGitFetcher(),
        depth=50,
        timeout_seconds=180.0,
        retry_allowed=False,
    )

    assert record is None
    scan = db_session.get(Scan, added.scan_id)
    job = db_session.get(Job, added.job_id)
    assert scan is not None
    assert scan.status == ScanStatus.FAILED
    assert job is not None
    assert job.status == JobStatus.FAILED
    # Artifact was deleted (ciphertext gone, key envelope erased) rather than left orphaned.
    artifact = db_session.scalars(select(Artifact).where(Artifact.org_id == org.id)).one()
    assert artifact.deleted_at is not None
    assert artifact.key_envelope is None
    ciphertext_files = [p for p in store_root.rglob("*") if p.is_file() and p.suffix != ".lock"]
    assert ciphertext_files == []


def test_fetch_repository_celery_task_runs_end_to_end(
    db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    org, user = _org_and_user(db_session)
    added = repos.add_repo_url(
        db_session,
        FakeQueue(db_session),
        org_id=org.id,
        raw_url="https://github.com/octocat/Hello-World",
        actor_id=user.id,
    )
    store, _ = _make_store(tmp_path)
    gate = _FixtureFetchGate(_github_v2_responses())
    # Bind the worker runtime's session_factory to the test transaction's connection.
    factory = sessionmaker(bind=db_session.connection(), expire_on_commit=False)

    monkeypatch.setattr(runtime, "session_factory", lambda: factory)
    monkeypatch.setattr(runtime, "settings", make_settings)
    monkeypatch.setattr(runtime, "repo_fetch_gate", lambda: gate)
    monkeypatch.setattr(runtime, "repo_fetcher", DulwichGitFetcher)
    monkeypatch.setattr(runtime, "artifact_store", lambda: store)
    monkeypatch.setattr(runtime, "artifact_policy", _policy)
    queued: list[tuple[str, UUID, UUID]] = []

    class _StubQueue:
        def __init__(self, _celery_app: object) -> None:
            pass

        def enqueue_workflow(
            self, header: tuple[JobTask, ...], tail: tuple[JobTask, ...], error: JobTask
        ) -> None:
            assert not header
            queued.extend((task.task_name, task.org_id, task.job_id) for task in tail)

    monkeypatch.setattr(fetch_task, "CeleryTaskQueue", _StubQueue)

    result = fetch_task.repository.apply(
        kwargs={"org_id": str(org.id), "job_id": str(added.job_id)}
    ).get()

    assert result is None
    db_session.expire_all()
    scan = db_session.get(Scan, added.scan_id)
    assert scan is not None
    assert scan.status == ScanStatus.RUNNING
    assert scan.stats is not None
    assert scan.stats["commit_sha"] == GITHUB_SHA
    assert [name for name, _, _ in queued] == [
        "analysis.verify_repo",
        *["analysis.code_scan"] * 4,
        "passive.diff",
        "passive.finalize",
    ]
    verify_job = db_session.get(Job, queued[0][2])
    assert verify_job is not None
    assert verify_job.stage == "verify"
    assert verify_job.status == JobStatus.QUEUED

"""Integration tests for repository ownership verification (#89, ADR 0017)."""

import io
import json
import secrets
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from attacksurf.domain.artifacts import ArtifactKind, ArtifactPolicy
from attacksurf.domain.assets import AssetNotFound, AssetSource, AssetType
from attacksurf.domain.git_fetch import (
    FetchGrant,
    GitFetchResult,
    GitRepoTarget,
    GitResponseStream,
)
from attacksurf.domain.github_app import InstallationStatus
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scanners import AssetRef
from attacksurf.domain.scans import JobStatus, ScanStatus, ScanTrigger
from attacksurf.domain.verification import (
    REPO_VERIFY_FILENAME,
    VerificationMethod,
    VerificationStatus,
)
from attacksurf.infra.crypto import EnvelopeCipher
from attacksurf.infra.db.models import (
    Artifact,
    AuditLog,
    GitHubInstallation,
    Job,
    Org,
    Scan,
    User,
    Verification,
)
from attacksurf.infra.storage import LocalArtifactStore
from attacksurf.sandbox_tools.verify_repo import verify_pack
from attacksurf.services import repo_fetches, repo_verification, repos, verifications
from attacksurf.services.artifacts import store_artifact
from attacksurf.services.assets import record_asset
from attacksurf.services.ownership import DbOwnershipChecker
from tests.fakes import FakeQueue
from tests.git_pack_fixtures import single_commit_pack_and_head


def _verify_job_id(queue: FakeQueue) -> UUID:
    header, tail, _failure, committed = queue.workflows[-1]
    assert not header
    assert committed
    assert tail[0].task_name == "analysis.verify_repo"
    return tail[0].job_id


class _PackFetcher:
    def __init__(
        self,
        pack: bytes,
        commit_sha: str,
        *,
        resolved_ref: str = "refs/heads/main",
        is_default_branch: bool = True,
        observed_at: datetime | None = None,
    ) -> None:
        self._pack = pack
        self._commit_sha = commit_sha
        self._resolved_ref = resolved_ref
        self._is_default_branch = is_default_branch
        self._observed_at = observed_at
        self.depths: list[int] = []

    def fetch(
        self,
        grant: FetchGrant,
        *,
        ref: str | None,
        depth: int,
        write_pack: Callable[[bytes], int],
    ) -> GitFetchResult:
        del grant, ref
        self.depths.append(depth)
        write_pack(self._pack)
        return GitFetchResult(
            commit_sha=self._commit_sha,
            resolved_ref=self._resolved_ref,
            observed_at=self._observed_at or datetime.now(UTC),
            is_default_branch=self._is_default_branch,
        )


class _FakeGate:
    def check_fetch(
        self,
        asset: AssetRef,
        *,
        authorization: str | None = None,
        max_body_bytes: int = 256 * 1024 * 1024,
        total_timeout_seconds: float = 180.0,
        stall_timeout_seconds: float = 30.0,
    ) -> FetchGrant:
        del authorization, max_body_bytes, total_timeout_seconds, stall_timeout_seconds
        host, path = asset.value.split("/", 1)
        return FetchGrant(
            target=GitRepoTarget(host=host, path=path),
            transport=_NoopTransport(),
        )


class _NoopTransport:
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        max_response_bytes: int,
    ) -> GitResponseStream:
        del method, url, headers, body, max_response_bytes
        raise AssertionError("not called")

    def close(self) -> None:
        return None


class _StagingSandboxRunner:
    """Runs the real `verify_repo.verify_pack` logic on the staged `/input/artifact`."""

    def __init__(self, staging_root: Path) -> None:
        self._staging_root = staging_root
        self.calls: list[tuple[str, UUID]] = []

    def run(self, analyzer: str, artifact_id: UUID) -> SandboxResult:
        self.calls.append((analyzer, artifact_id))
        staged = self._staging_root / str(artifact_id) / "artifact"
        assert staged.is_file()
        code, payload = verify_pack(staged)
        return SandboxResult(
            exit_code=code,
            stdout=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        )


def _org_and_user(session: Session, slug: str = "acme") -> tuple[Org, User]:
    org = Org(name=slug.title(), slug=slug)
    user = User(email=f"alice@{slug}.test", password_hash="x")
    session.add_all([org, user])
    session.flush()
    return org, user


def _store(tmp_path: Path) -> tuple[LocalArtifactStore, Path, Path]:
    store_root = tmp_path / "artifacts"
    staging_root = tmp_path / "staging"
    staging_root.mkdir(parents=True, exist_ok=True)
    cipher = EnvelopeCipher(secrets.token_bytes(32), purpose=b"artifacts")
    return LocalArtifactStore(store_root, staging_root, cipher), store_root, staging_root


def _policy() -> ArtifactPolicy:
    return ArtifactPolicy(
        max_bytes=16 * 1024 * 1024,
        org_quota_bytes=64 * 1024 * 1024,
        retention_hours=24,
    )


def _checker(session: Session) -> DbOwnershipChecker:
    return DbOwnershipChecker(sessionmaker(bind=session.get_bind()))


def test_unverified_public_repo_skips_analysis_deletes_artifact_and_hides_token(
    db_session: Session, tmp_path: Path
) -> None:
    org, user = _org_and_user(db_session)
    queue = FakeQueue(db_session)
    store, store_root, staging_root = _store(tmp_path)
    added = repos.add_repo_url(
        db_session,
        queue,
        org_id=org.id,
        raw_url="https://github.com/acme/public-app",
        actor_id=user.id,
    )
    verification = db_session.scalars(
        select(Verification).where(Verification.asset_id == added.asset_id)
    ).one()
    assert verification.method == VerificationMethod.REPO_FILE
    assert verification.status == VerificationStatus.PENDING

    pack, commit_sha = single_commit_pack_and_head({"README.md": b"hello\n"})
    record = repo_fetches.run_repo_fetch(
        db_session,
        org.id,
        added.job_id,
        gate=_FakeGate(),
        store=store,
        policy=_policy(),
        fetcher=_PackFetcher(pack, commit_sha),
        depth=50,
        timeout_seconds=180.0,
        retry_allowed=False,
        queue=queue,
    )
    assert record is not None

    scan = db_session.get_one(Scan, added.scan_id)
    assert scan.status == ScanStatus.RUNNING
    verify_job_id = _verify_job_id(queue)

    sandbox = _StagingSandboxRunner(staging_root)
    status = repo_verification.run_repo_verification(
        db_session,
        org.id,
        verify_job_id,
        store=store,
        sandbox=sandbox,
        queue=queue,
        retry_allowed=False,
    )

    assert status == VerificationStatus.PENDING
    assert sandbox.calls == [("repo-verify", record.artifact_id)]
    assert not (staging_root / str(record.artifact_id)).exists()

    artifact = db_session.get_one(Artifact, record.artifact_id)
    assert artifact.deleted_at is not None
    assert artifact.key_envelope is None
    assert not (store_root / artifact.storage_key).exists()

    db_session.refresh(scan)
    assert scan.status == ScanStatus.COMPLETED
    assert scan.stats is not None
    assert scan.stats["ownership_skipped"] is True

    skipped_jobs = db_session.scalars(
        select(Job).where(Job.scan_id == scan.id, Job.stage == "analysis")
    ).all()
    assert len(skipped_jobs) == len(repos.CODE_SCANNERS)
    for skipped in skipped_jobs:
        assert skipped.status == JobStatus.SKIPPED
        assert skipped.error is not None
        assert ".attacksurf-verify" in skipped.error
        assert verification.token not in skipped.error

    audits = db_session.scalars(select(AuditLog).where(AuditLog.org_id == org.id)).all()
    assert any(a.action == "repo.scan_skipped_unverified" for a in audits)
    for entry in audits:
        assert verification.token not in json.dumps(entry.details)
    assert not _checker(db_session).is_verified(
        org.id, AssetRef(type=AssetType.REPO, value="github.com/acme/public-app")
    )


def test_verified_public_repo_sets_verified_and_removing_file_revokes_immediately(
    db_session: Session, tmp_path: Path
) -> None:
    org, user = _org_and_user(db_session)
    queue = FakeQueue(db_session)
    store, _store_root, staging_root = _store(tmp_path)
    added = repos.add_repo_url(
        db_session,
        queue,
        org_id=org.id,
        raw_url="https://github.com/acme/verified-app",
        actor_id=user.id,
    )
    verification = db_session.scalars(
        select(Verification).where(Verification.asset_id == added.asset_id)
    ).one()
    proof_line = f"attacksurf-verification={verification.token}\n".encode()

    pack, commit_sha = single_commit_pack_and_head({REPO_VERIFY_FILENAME: proof_line})
    record = repo_fetches.run_repo_fetch(
        db_session,
        org.id,
        added.job_id,
        gate=_FakeGate(),
        store=store,
        policy=_policy(),
        fetcher=_PackFetcher(pack, commit_sha),
        depth=50,
        timeout_seconds=180.0,
        retry_allowed=False,
        queue=queue,
    )
    assert record is not None
    verify_job_id = _verify_job_id(queue)
    sandbox = _StagingSandboxRunner(staging_root)

    status = repo_verification.run_repo_verification(
        db_session,
        org.id,
        verify_job_id,
        store=store,
        sandbox=sandbox,
        queue=queue,
        retry_allowed=False,
    )

    assert status == VerificationStatus.VERIFIED
    scan = db_session.get_one(Scan, added.scan_id)
    assert scan.status is ScanStatus.RUNNING
    assert scan.stats["repo_analysis"] == {
        "artifact_id": str(record.artifact_id),
        "commit_sha": commit_sha,
    }
    _, tail, _, _ = queue.workflows[-1]
    assert [task.task_name for task in tail] == [
        "analysis.verify_repo",
        *["analysis.code_scan"] * 4,
        "passive.diff",
        "passive.finalize",
    ]
    assert (
        tuple(db_session.get_one(Job, t.job_id).scanner for t in tail[1:-2]) == repos.CODE_SCANNERS
    )
    assert (
        repo_verification.run_repo_verification(
            db_session,
            org.id,
            verify_job_id,
            store=store,
            sandbox=sandbox,
            queue=queue,
            retry_allowed=False,
        )
        is None
    )
    assert len(queue.workflows) == 1
    assert sandbox.calls == [("repo-verify", record.artifact_id)]
    db_session.refresh(verification)
    assert verification.status == VerificationStatus.VERIFIED
    assert verification.verified_at is not None
    assert _checker(db_session).is_verified(
        org.id, AssetRef(type=AssetType.REPO, value="github.com/acme/verified-app")
    )
    verified_audit = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "asset.ownership_verified")
    ).one()
    assert verified_audit.details["method"] == "repo_file"
    assert verified_audit.details["commit_sha"] == commit_sha

    # Removing `.attacksurf-verify` on a subsequent fetch immediately revokes the proof.
    added_2 = repos.add_repo_url(
        db_session,
        queue,
        org_id=org.id,
        raw_url="https://github.com/acme/verified-app",
        actor_id=user.id,
    )
    pack_2, sha_2 = single_commit_pack_and_head({"README.md": b"proof removed\n"})
    record_2 = repo_fetches.run_repo_fetch(
        db_session,
        org.id,
        added_2.job_id,
        gate=_FakeGate(),
        store=store,
        policy=_policy(),
        fetcher=_PackFetcher(pack_2, sha_2),
        depth=50,
        timeout_seconds=180.0,
        retry_allowed=False,
        queue=queue,
    )
    assert record_2 is not None
    verify_job_2 = _verify_job_id(queue)
    status_2 = repo_verification.run_repo_verification(
        db_session,
        org.id,
        verify_job_2,
        store=store,
        sandbox=sandbox,
        queue=queue,
        retry_allowed=False,
    )

    assert status_2 == VerificationStatus.REVOKED
    db_session.refresh(verification)
    assert verification.status == VerificationStatus.REVOKED
    assert verification.expires_at is None
    assert not _checker(db_session).is_verified(
        org.id, AssetRef(type=AssetType.REPO, value="github.com/acme/verified-app")
    )
    assert db_session.get_one(Artifact, record_2.artifact_id).deleted_at is not None
    assert db_session.scalars(
        select(AuditLog).where(AuditLog.action == "asset.ownership_revoked")
    ).one()


def test_non_default_branch_proof_is_refused(db_session: Session, tmp_path: Path) -> None:
    org, user = _org_and_user(db_session)
    queue = FakeQueue(db_session)
    store, _store_root, staging_root = _store(tmp_path)
    added = repos.add_repo_url(
        db_session,
        queue,
        org_id=org.id,
        raw_url="https://github.com/acme/branch-app",
        ref="refs/heads/pr-branch",
        actor_id=user.id,
    )
    verification = db_session.scalars(
        select(Verification).where(Verification.asset_id == added.asset_id)
    ).one()
    pack, sha = single_commit_pack_and_head(
        {REPO_VERIFY_FILENAME: f"attacksurf-verification={verification.token}\n".encode()}
    )
    repo_fetches.run_repo_fetch(
        db_session,
        org.id,
        added.job_id,
        gate=_FakeGate(),
        store=store,
        policy=_policy(),
        fetcher=_PackFetcher(
            pack, sha, resolved_ref="refs/heads/pr-branch", is_default_branch=False
        ),
        depth=50,
        timeout_seconds=180.0,
        retry_allowed=False,
        queue=queue,
    )
    verify_job_id = _verify_job_id(queue)
    status = repo_verification.run_repo_verification(
        db_session,
        org.id,
        verify_job_id,
        store=store,
        sandbox=_StagingSandboxRunner(staging_root),
        queue=queue,
        retry_allowed=False,
    )

    assert status == VerificationStatus.PENDING
    assert not _checker(db_session).is_verified(
        org.id, AssetRef(type=AssetType.REPO, value="github.com/acme/branch-app")
    )


def test_non_default_branch_preserves_existing_proof(db_session: Session, tmp_path: Path) -> None:
    org, user = _org_and_user(db_session)
    queue = FakeQueue(db_session)
    store, _store_root, staging_root = _store(tmp_path)
    added = repos.add_repo_url(
        db_session,
        queue,
        org_id=org.id,
        raw_url="https://github.com/acme/branch-app",
        ref="refs/tags/v1",
        actor_id=user.id,
    )
    proof = db_session.scalars(
        select(Verification).where(Verification.asset_id == added.asset_id)
    ).one()
    checked_at = datetime.now(UTC) - timedelta(hours=1)
    verifications.record_repo_check(
        db_session, proof, (f"attacksurf-verification={proof.token}",), now=checked_at
    )
    expires_at = proof.expires_at
    db_session.commit()
    pack, sha = single_commit_pack_and_head({"README.md": b"a tag without a proof file\n"})
    record = repo_fetches.run_repo_fetch(
        db_session,
        org.id,
        added.job_id,
        gate=_FakeGate(),
        store=store,
        policy=_policy(),
        fetcher=_PackFetcher(pack, sha, resolved_ref="refs/tags/v1", is_default_branch=False),
        depth=50,
        timeout_seconds=180.0,
        retry_allowed=False,
        queue=queue,
    )
    assert record is not None

    repo_verification.run_repo_verification(
        db_session,
        org.id,
        _verify_job_id(queue),
        store=store,
        sandbox=_StagingSandboxRunner(staging_root),
        queue=queue,
        retry_allowed=False,
    )

    db_session.refresh(proof)
    assert proof.status is VerificationStatus.VERIFIED
    assert proof.last_checked_at == checked_at
    assert proof.expires_at == expires_at
    assert db_session.get_one(Scan, added.scan_id).stats["ownership_skipped"] is True
    assert db_session.get_one(Artifact, record.artifact_id).deleted_at is not None


@pytest.mark.parametrize("pack_rejected", [True, False], ids=["rejected-pack", "sha-mismatch"])
def test_failed_scan_verification_deletes_artifact(
    db_session: Session, tmp_path: Path, pack_rejected: bool
) -> None:
    org, user = _org_and_user(db_session)
    queue = FakeQueue(db_session)
    store, store_root, staging_root = _store(tmp_path)
    added = repos.add_repo_url(
        db_session,
        queue,
        org_id=org.id,
        raw_url="https://github.com/acme/failure",
        actor_id=user.id,
    )
    pack, _sha = single_commit_pack_and_head({"README.md": b"hello\n"})
    fetcher = _PackFetcher(b"invalid pack" if pack_rejected else pack, "1" * 40)
    record = repo_fetches.run_repo_fetch(
        db_session,
        org.id,
        added.job_id,
        gate=_FakeGate(),
        store=store,
        policy=_policy(),
        fetcher=fetcher,
        depth=50,
        timeout_seconds=180.0,
        retry_allowed=False,
        queue=queue,
    )
    assert record is not None
    verify_job_id = _verify_job_id(queue)

    result = repo_verification.run_repo_verification(
        db_session,
        org.id,
        verify_job_id,
        store=store,
        sandbox=_StagingSandboxRunner(staging_root),
        queue=queue,
        retry_allowed=False,
    )

    assert result is None
    assert db_session.get_one(Job, verify_job_id).status is JobStatus.FAILED
    assert db_session.get_one(Scan, added.scan_id).status is ScanStatus.FAILED
    artifact = db_session.get_one(Artifact, record.artifact_id)
    assert artifact.deleted_at is not None
    assert artifact.key_envelope is None
    assert not (store_root / artifact.storage_key).exists()


def test_standalone_verify_now_fetches_depth_1_and_cleans_temporary_artifact(
    db_session: Session, tmp_path: Path
) -> None:
    org, user = _org_and_user(db_session)
    queue = FakeQueue(db_session)
    store, store_root, staging_root = _store(tmp_path)
    asset = record_asset(
        db_session, org.id, AssetType.REPO, "github.com/acme/manual", source=AssetSource.USER
    )
    verification = verifications.start_verification(
        db_session, queue, org_id=org.id, asset_id=asset.id, actor_id=user.id
    )
    fetch_job_id = queue.sent[-1][2]
    assert queue.sent[-1][0] == "fetch.repository"

    pack, sha = single_commit_pack_and_head(
        {REPO_VERIFY_FILENAME: f"attacksurf-verification={verification.token}\n".encode()}
    )
    fetcher = _PackFetcher(pack, sha)
    record = repo_fetches.run_repo_fetch(
        db_session,
        org.id,
        fetch_job_id,
        gate=_FakeGate(),
        store=store,
        policy=_policy(),
        fetcher=fetcher,
        depth=50,
        timeout_seconds=180.0,
        retry_allowed=False,
        queue=queue,
    )
    assert record is not None
    assert fetcher.depths == [1]

    verify_job_id = queue.sent[-1][2]
    assert queue.sent[-1][0] == "analysis.verify_repo"
    status = repo_verification.run_repo_verification(
        db_session,
        org.id,
        verify_job_id,
        store=store,
        sandbox=_StagingSandboxRunner(staging_root),
        queue=queue,
        retry_allowed=False,
    )

    assert status == VerificationStatus.VERIFIED
    artifact = db_session.get_one(Artifact, record.artifact_id)
    assert artifact.deleted_at is not None
    assert not (store_root / artifact.storage_key).exists()


def test_overlapping_standalone_checks_use_their_own_fetched_artifacts(
    db_session: Session, tmp_path: Path
) -> None:
    org, user = _org_and_user(db_session)
    queue = FakeQueue(db_session)
    store, _store_root, staging_root = _store(tmp_path)
    asset = record_asset(
        db_session, org.id, AssetType.REPO, "github.com/acme/overlapping", source=AssetSource.USER
    )
    proof = verifications.start_verification(
        db_session, queue, org_id=org.id, asset_id=asset.id, actor_id=user.id
    )
    first_fetch = queue.sent[-1][2]
    verifications.queue_check(db_session, queue, org_id=org.id, asset_id=asset.id)
    second_fetch = queue.sent[-1][2]
    checks: list[tuple[UUID, UUID]] = []
    for fetch_job_id, readme in ((first_fetch, b"first\n"), (second_fetch, b"second\n")):
        pack, sha = single_commit_pack_and_head(
            {
                REPO_VERIFY_FILENAME: f"attacksurf-verification={proof.token}\n".encode(),
                "README.md": readme,
            }
        )
        record = repo_fetches.run_repo_fetch(
            db_session,
            org.id,
            fetch_job_id,
            gate=_FakeGate(),
            store=store,
            policy=_policy(),
            fetcher=_PackFetcher(pack, sha),
            depth=50,
            timeout_seconds=180.0,
            retry_allowed=False,
            queue=queue,
        )
        assert record is not None
        checks.append((queue.sent[-1][2], record.artifact_id))

    sandbox = _StagingSandboxRunner(staging_root)
    for verify_job_id, _artifact_id in checks:
        assert (
            repo_verification.run_repo_verification(
                db_session,
                org.id,
                verify_job_id,
                store=store,
                sandbox=sandbox,
                queue=queue,
                retry_allowed=False,
            )
            is VerificationStatus.VERIFIED
        )

    assert sandbox.calls == [("repo-verify", artifact_id) for _, artifact_id in checks]
    for _, artifact_id in checks:
        assert db_session.get_one(Artifact, artifact_id).deleted_at is not None


@pytest.mark.parametrize("newest_has_proof", [False, True], ids=["revocation", "renewal"])
def test_older_repo_check_cannot_overwrite_newer_proof(
    db_session: Session, tmp_path: Path, newest_has_proof: bool
) -> None:
    org, user = _org_and_user(db_session)
    queue = FakeQueue(db_session)
    store, _store_root, staging_root = _store(tmp_path)
    added = repos.add_repo_url(
        db_session,
        queue,
        org_id=org.id,
        raw_url="https://github.com/acme/ordered",
        actor_id=user.id,
    )
    proof = db_session.scalars(
        select(Verification).where(Verification.asset_id == added.asset_id)
    ).one()
    token_line = f"attacksurf-verification={proof.token}"
    old_time = datetime.now(UTC) - timedelta(hours=1)
    new_time = old_time + timedelta(minutes=15)
    verifications.record_repo_check(
        db_session, proof, (token_line,), now=old_time - timedelta(minutes=15)
    )
    db_session.commit()

    verifications.queue_check(db_session, queue, org_id=org.id, asset_id=added.asset_id)
    newer_fetch_job = queue.sent[-1][2]
    checks: dict[UUID, tuple[UUID, UUID]] = {}
    # The earlier advertisement can also belong to the pack that finishes transferring last.
    for fetch_job, has_proof, observed_at in (
        (newer_fetch_job, newest_has_proof, new_time),
        (added.job_id, not newest_has_proof, old_time),
    ):
        files = {REPO_VERIFY_FILENAME: token_line.encode()} if has_proof else {"README.md": b"gone"}
        pack, sha = single_commit_pack_and_head(files)
        outcome = repo_fetches.run_repo_fetch(
            db_session,
            org.id,
            fetch_job,
            gate=_FakeGate(),
            store=store,
            policy=_policy(),
            fetcher=_PackFetcher(pack, sha, observed_at=observed_at),
            depth=50,
            timeout_seconds=180.0,
            retry_allowed=False,
            queue=queue,
        )
        assert outcome is not None
        checks[fetch_job] = (
            _verify_job_id(queue) if fetch_job == added.job_id else queue.sent[-1][2],
            outcome.artifact_id,
        )

    sandbox = _StagingSandboxRunner(staging_root)
    expected = VerificationStatus.VERIFIED if newest_has_proof else VerificationStatus.REVOKED
    newer_job, _ = checks[newer_fetch_job]
    assert (
        repo_verification.run_repo_verification(
            db_session,
            org.id,
            newer_job,
            store=store,
            sandbox=sandbox,
            queue=queue,
            retry_allowed=False,
        )
        is expected
    )
    newer_checked_at, newer_expiry = proof.last_checked_at, proof.expires_at
    older_job, older_artifact = checks[added.job_id]
    repo_verification.run_repo_verification(
        db_session,
        org.id,
        older_job,
        store=store,
        sandbox=sandbox,
        queue=queue,
        retry_allowed=False,
    )

    db_session.refresh(proof)
    assert proof.status is expected
    assert proof.last_checked_at == newer_checked_at == new_time
    assert proof.expires_at == newer_expiry
    assert db_session.get_one(Scan, added.scan_id).stats["ownership_skipped"] is True
    assert db_session.get_one(Job, older_job).status is JobStatus.SKIPPED
    assert db_session.get_one(Artifact, older_artifact).deleted_at is not None


def test_due_verifications_ignores_repo_file_method(db_session: Session) -> None:
    org, _user = _org_and_user(db_session)
    domain = record_asset(
        db_session, org.id, AssetType.DOMAIN, "example.com", source=AssetSource.USER
    )
    repo = record_asset(
        db_session, org.id, AssetType.REPO, "github.com/acme/app", source=AssetSource.USER
    )
    now = datetime.now(UTC)
    db_session.add_all(
        [
            Verification(
                org_id=org.id,
                asset_id=domain.id,
                method=VerificationMethod.DNS_TXT,
                token="dns-token",
                status=VerificationStatus.VERIFIED,
                verified_at=now - timedelta(days=1),
                recheck_at=now - timedelta(minutes=5),
                expires_at=now + timedelta(hours=3),
            ),
            Verification(
                org_id=org.id,
                asset_id=repo.id,
                method=VerificationMethod.REPO_FILE,
                token="repo-token",
                status=VerificationStatus.VERIFIED,
                verified_at=now - timedelta(days=1),
                recheck_at=None,
                expires_at=now + timedelta(hours=3),
            ),
        ]
    )
    db_session.flush()

    due = verifications.due_verifications(db_session, now)

    assert [(o, a) for o, a, _v in due] == [(org.id, domain.id)]


def test_db_ownership_checker_covers_uploads_github_app_and_public_repos(
    db_session: Session,
) -> None:
    org, _user = _org_and_user(db_session)
    checker = _checker(db_session)

    upload = record_asset(
        db_session, org.id, AssetType.REPO, "upload/demo-zip", source=AssetSource.USER
    )
    assert checker.is_verified(org.id, AssetRef(type=AssetType.REPO, value=upload.value))

    inst = GitHubInstallation(
        org_id=org.id,
        installation_id=9001,
        account="acme",
        account_type="Organization",
        status=InstallationStatus.ACTIVE,
    )
    db_session.add(inst)
    db_session.flush()
    gh_repo = record_asset(
        db_session, org.id, AssetType.REPO, "github.com/acme/private-app", source=AssetSource.USER
    )
    gh_repo.details = {"github": {"installation_id": 9001, "verified_by_installation": True}}
    db_session.flush()
    assert checker.is_verified(org.id, AssetRef(type=AssetType.REPO, value=gh_repo.value))

    inst.status = InstallationStatus.SUSPENDED
    db_session.flush()
    assert not checker.is_verified(org.id, AssetRef(type=AssetType.REPO, value=gh_repo.value))

    archived = record_asset(
        db_session, org.id, AssetType.REPO, "upload/archived-zip", source=AssetSource.USER
    )
    archived.is_active = False
    archived.deactivated_at = datetime.now(UTC)
    db_session.flush()
    assert not checker.is_verified(org.id, AssetRef(type=AssetType.REPO, value=archived.value))


def test_verification_and_verify_worker_enforce_tenant_isolation(
    db_session: Session, tmp_path: Path
) -> None:
    org_a, user_a = _org_and_user(db_session, "org-a")
    org_b, user_b = _org_and_user(db_session, "org-b")
    queue = FakeQueue(db_session)
    store, _store_root, staging_root = _store(tmp_path)

    added_a = repos.add_repo_url(
        db_session,
        queue,
        org_id=org_a.id,
        raw_url="https://github.com/acme/tenant-a",
        actor_id=user_a.id,
    )
    with pytest.raises(AssetNotFound):
        verifications.start_verification(
            db_session, queue, org_id=org_b.id, asset_id=added_a.asset_id, actor_id=user_b.id
        )
    with pytest.raises(AssetNotFound):
        verifications.queue_check(db_session, queue, org_id=org_b.id, asset_id=added_a.asset_id)

    # Even if org_b somehow holds an artifact ID, verification refuses mismatched orgs.
    pack, sha = single_commit_pack_and_head({"README.md": b"hi\n"})
    artifact = store_artifact(
        db_session,
        store,
        _policy(),
        org_id=org_a.id,
        asset_id=added_a.asset_id,
        kind=ArtifactKind.REPO,
        source=io.BytesIO(pack),
        actor_id=user_a.id,
    )
    repo_b = record_asset(
        db_session,
        org_b.id,
        AssetType.REPO,
        "github.com/acme/tenant-b",
        source=AssetSource.USER,
    )
    db_session.flush()
    scan_b = Scan(
        org_id=org_b.id,
        root_asset_id=repo_b.id,
        profile="code",
        status=ScanStatus.RUNNING,
        triggered_by=ScanTrigger.USER,
        stats={"artifact_id": str(artifact.id), "commit_sha": sha},
    )
    db_session.add(scan_b)
    db_session.flush()
    job_b = Job(
        org_id=org_b.id,
        scan_id=scan_b.id,
        stage="verify",
        asset_id=scan_b.root_asset_id,
        status=JobStatus.QUEUED,
    )
    db_session.add(job_b)
    db_session.commit()

    result = repo_verification.run_repo_verification(
        db_session,
        org_b.id,
        job_b.id,
        store=store,
        sandbox=_StagingSandboxRunner(staging_root),
        queue=FakeQueue(db_session),
        retry_allowed=False,
    )
    assert result is None
    db_session.refresh(job_b)
    assert job_b.status == JobStatus.FAILED

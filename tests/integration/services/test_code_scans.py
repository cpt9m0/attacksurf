"""Integration tests for `run_code_scan`, pipeline diff/finalize, and AI exclusion (#212)."""

import hashlib
import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from attacksurf.ai.triage import prepare_triage
from attacksurf.domain.artifacts import ArtifactKind, ArtifactPolicy
from attacksurf.domain.assets import AssetSource, AssetType
from attacksurf.domain.events import DomainEvent
from attacksurf.domain.findings import FindingStatus, Severity
from attacksurf.domain.jobs import TransientJobError
from attacksurf.domain.sandbox import SandboxError, SandboxResult
from attacksurf.domain.scans import JobStatus, ScanStatus
from attacksurf.domain.verification import VerificationMethod, VerificationStatus, new_token
from attacksurf.infra.crypto import HmacSecretHasher
from attacksurf.infra.db.models import (
    Artifact,
    Asset,
    AssetRelation,
    Evidence,
    Finding,
    Job,
    Org,
    Scan,
    Verification,
)
from attacksurf.infra.db.tenancy import scoped
from attacksurf.infra.scope_guard import ScopeGuard, UnverifiedOwnership
from attacksurf.scanners.code import config as _code_config  # noqa: F401
from attacksurf.scanners.code import deps as _code_deps  # noqa: F401
from attacksurf.scanners.code import sast as _code_sast  # noqa: F401
from attacksurf.scanners.code import secrets as _code_secrets  # noqa: F401
from attacksurf.scanners.registry import registry
from attacksurf.services import (
    assets,
    code_scans,
    jobs,
    notifications,
    repos,
    scan_diff,
    scans,
    summary,
    triage,
)
from tests.fakes import FakeArtifactStore, FakeQueue
from tests.helpers import make_settings
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

ZIP = (Path(__file__).resolve().parents[2] / "fixtures" / "archives" / "ok.zip").read_bytes()
POLICY_ZERO = ArtifactPolicy(
    max_bytes=1024 * 1024, org_quota_bytes=4 * 1024 * 1024, retention_hours=0
)
POLICY_KEEP = ArtifactPolicy(
    max_bytes=1024 * 1024, org_quota_bytes=4 * 1024 * 1024, retention_hours=24
)


class _FakeSandbox:
    def __init__(self, outcome: SandboxResult | Exception | dict[str, SandboxResult]) -> None:
        self.outcome = outcome
        self.calls: list[tuple[str, UUID]] = []

    def run(self, analyzer: str, artifact_id: UUID) -> SandboxResult:
        self.calls.append((analyzer, artifact_id))
        if isinstance(self.outcome, Exception):
            raise self.outcome
        if isinstance(self.outcome, dict):
            return self.outcome[analyzer]
        return self.outcome


class _RecordingEvents:
    def __init__(self) -> None:
        self.events: list[DomainEvent] = []

    def publish(self, event: DomainEvent) -> None:
        self.events.append(event)


def _gate(sandbox: _FakeSandbox) -> ScopeGuard:
    return ScopeGuard(
        dns=StubDns(),  # type: ignore[arg-type]
        http=StubHttp(),  # type: ignore[arg-type]
        ownership=UnverifiedOwnership(),
        sandbox=sandbox,
        secret_hasher=HmacSecretHasher(b"k" * 32),
    )


def _org(session: Session, slug: str = "acme") -> UUID:
    org = Org(name=slug, slug=slug)
    session.add(org)
    session.commit()
    return org.id


def _clean_deps_payload() -> bytes:
    return json.dumps(
        {
            "version": 1,
            "status": "ok",
            "osv_snapshot": {
                "snapshot_id": "20261201T034500Z-fixture1",
                "synced_at": datetime.now(UTC).isoformat(),
                "sha256": "a" * 64,
            },
            "extraction": {
                "format": "zip",
                "files": 1,
                "total_bytes": 42,
                "skipped": 0,
                "skipped_sample": [],
            },
            "sources": [],
            "packages": [],
        }
    ).encode("utf-8")


def _upload_sample(
    session: Session, store: FakeArtifactStore, org_id: UUID, policy: ArtifactPolicy = POLICY_ZERO
) -> tuple[repos.AssetUpload, dict[str, Job]]:
    upload = repos.upload_repo_archive(
        session,
        store,
        policy,
        FakeQueue(session),
        org_id=org_id,
        filename="sample.zip",
        source=io.BytesIO(ZIP),
        actor_id=None,
    )
    all_jobs = list(
        session.scalars(select(Job).where(Job.scan_id == upload.scan_id).order_by(Job.id)).all()
    )
    jobs_by_key: dict[str, Job] = {}
    for row in all_jobs:
        if row.stage == "analysis":
            if row.scanner == "code.secrets":
                jobs_by_key["analysis"] = row
            if row.scanner:
                jobs_by_key[row.scanner] = row
        else:
            jobs_by_key[row.stage] = row
    return upload, jobs_by_key


def _clean_config_payload() -> bytes:
    return json.dumps(
        {
            "version": 1,
            "status": "ok",
            "extraction": {
                "format": "zip",
                "files": 1,
                "total_bytes": 42,
                "skipped": 0,
                "skipped_sample": [],
            },
            "findings": [],
            "skipped_files": {"vendored": 0, "generated": 0, "minified": 0, "large": 0},
            "findings_truncated": False,
            "capped_rules": [],
        }
    ).encode("utf-8")


def _ok_payload(
    *, sha256_hex: str, path: str = "src/app.py", line: int = 10, suppressed: bool = False
) -> bytes:
    return json.dumps(
        {
            "version": 2,
            "suppressed": int(suppressed),
            "status": "ok",
            "extraction": {
                "format": "zip",
                "files": 1,
                "total_bytes": 42,
                "skipped": 0,
                "skipped_sample": [],
            },
            "findings": [
                {
                    "rule": "aws-access-token",
                    "path": path,
                    "line": line,
                    "preview": "AKIA…WXYZ",
                    "sha256": sha256_hex,
                    "suppressed": suppressed,
                    "suppression_reason": "gitleaksignore" if suppressed else None,
                }
            ],
        }
    ).encode("utf-8")


def _clean_payload() -> bytes:
    return json.dumps(
        {
            "version": 1,
            "status": "ok",
            "extraction": {
                "format": "zip",
                "files": 1,
                "total_bytes": 42,
                "skipped": 0,
                "skipped_sample": [],
            },
            "findings": [],
        }
    ).encode("utf-8")


def _clean_sast_payload() -> bytes:
    return json.dumps(
        {
            "version": 1,
            "status": "ok",
            "engine": "opengrep",
            "engine_version": "2.0.0",
            "extraction": {
                "format": "zip",
                "files": 1,
                "total_bytes": 42,
                "skipped": 0,
                "skipped_sample": [],
            },
            "skipped_files": {"vendored": 0, "minified": 0, "generated": 0, "large": 0},
            "findings": [],
            "findings_truncated": False,
            "capped_rules": [],
        }
    ).encode("utf-8")


def _sast_finding_payload() -> bytes:
    return json.dumps(
        {
            "version": 1,
            "status": "ok",
            "engine": "opengrep",
            "engine_version": "2.0.0",
            "extraction": {
                "format": "zip",
                "files": 1,
                "total_bytes": 42,
                "skipped": 0,
                "skipped_sample": [],
            },
            "skipped_files": {"vendored": 1, "minified": 0, "generated": 0, "large": 0},
            "findings": [
                {
                    "rule": "code.sast.sql_injection",
                    "engine_rule": "python-sql-injection",
                    "language": "python",
                    "path": "src/app.py",
                    "start_line": 14,
                    "end_line": 14,
                    "confidence": "high",
                    "message": "SQL query constructed with string formatting.",
                    "snippet": 'cursor.execute(f"SELECT * FROM users WHERE id = {uid}")',
                    "snippet_truncated": False,
                }
            ],
            "findings_truncated": False,
            "capped_rules": [],
        }
    ).encode("utf-8")


def test_run_code_scan_persists_findings_unstages_and_deletes_at_zero_retention(
    db_session: Session,
) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload, jobs_by_stage = _upload_sample(db_session, store, org_id, POLICY_ZERO)
    raw_sha = hashlib.sha256(b"secret-material").hexdigest()
    config_payload = json.dumps(
        {
            "version": 1,
            "status": "ok",
            "extraction": {
                "format": "zip",
                "files": 2,
                "total_bytes": 120,
                "skipped": 0,
                "skipped_sample": [],
            },
            "findings": [
                {
                    "rule": "code.docker.root_user",
                    "family": "docker",
                    "path": "Dockerfile",
                    "line": 1,
                    "detail": "Final Dockerfile stage omits a non-root USER instruction.",
                    "meta": {"instruction": "USER", "user": "root"},
                }
            ],
            "skipped_files": {"vendored": 0, "generated": 0, "minified": 0, "large": 0},
            "findings_truncated": False,
            "capped_rules": [],
        }
    ).encode("utf-8")
    sandbox = _FakeSandbox(
        {
            "gitleaks": SandboxResult(0, _ok_payload(sha256_hex=raw_sha)),
            "trivy": SandboxResult(0, config_payload),
            "osv-scanner": SandboxResult(0, _clean_deps_payload()),
            "opengrep": SandboxResult(0, _sast_finding_payload()),
        }
    )
    events = _RecordingEvents()

    code_scans.run_code_scan(
        db_session,
        org_id,
        jobs_by_stage["code.secrets"].id,
        store=store,
        policy=POLICY_ZERO,
        registry=registry,
        gate=_gate(sandbox),
        events=events,
        retry_allowed=True,
    )

    # Other analysis jobs are still queued: artifact must stay until the last one finishes.
    assert upload.artifact_id not in store.staged
    assert store.deleted == []

    code_scans.run_code_scan(
        db_session,
        org_id,
        jobs_by_stage["code.config"].id,
        store=store,
        policy=POLICY_ZERO,
        registry=registry,
        gate=_gate(sandbox),
        events=events,
        retry_allowed=True,
    )
    assert upload.artifact_id not in store.staged
    assert store.deleted == []

    code_scans.run_code_scan(
        db_session,
        org_id,
        jobs_by_stage["code.deps"].id,
        store=store,
        policy=POLICY_ZERO,
        registry=registry,
        gate=_gate(sandbox),
        events=events,
        retry_allowed=True,
    )
    assert upload.artifact_id not in store.staged
    assert store.deleted == []

    code_scans.run_code_scan(
        db_session,
        org_id,
        jobs_by_stage["code.sast"].id,
        store=store,
        policy=POLICY_ZERO,
        registry=registry,
        gate=_gate(sandbox),
        events=events,
        retry_allowed=True,
    )

    assert sandbox.calls == [
        ("gitleaks", upload.artifact_id),
        ("trivy", upload.artifact_id),
        ("osv-scanner", upload.artifact_id),
        ("opengrep", upload.artifact_id),
    ]
    assert upload.artifact_id not in store.staged
    assert (org_id, upload.artifact_id) in store.deleted
    asset = db_session.get_one(Asset, upload.asset_id)
    assert asset.details["secrets_scan"]["format"] == "zip"
    assert asset.details["config_scan"]["format"] == "zip"
    assert asset.details["sast_scan"]["engine"] == "opengrep"
    assert asset.details["sast_scan"]["skipped_files"]["vendored"] == 1
    findings = db_session.scalars(select(Finding).where(Finding.asset_id == asset.id)).all()
    assert sorted(f.rule_id for f in findings) == [
        "code.docker.root_user",
        "code.sast.sql_injection",
        "code.secrets.aws_access_key",
    ]
    assert db_session.get_one(Job, jobs_by_stage["code.secrets"].id).status == JobStatus.COMPLETED
    assert db_session.get_one(Job, jobs_by_stage["code.config"].id).status == JobStatus.COMPLETED
    assert db_session.get_one(Job, jobs_by_stage["code.deps"].id).status == JobStatus.COMPLETED
    assert db_session.get_one(Job, jobs_by_stage["code.sast"].id).status == JobStatus.COMPLETED

    scan_diff.diff_scan(db_session, org_id, jobs_by_stage["diff"].id, events)
    jobs.mark_job_completed(db_session, org_id, jobs_by_stage["diff"].id)
    scans.finalize_scan(
        db_session, FakeQueue(db_session), org_id, jobs_by_stage["finalize"].id, events
    )
    assert db_session.get_one(Scan, upload.scan_id).status == ScanStatus.COMPLETED


def test_code_scan_links_only_current_verified_roots_owned_by_the_org(db_session: Session) -> None:
    org_id, other_org_id = _org(db_session), _org(db_session, "other")
    now = datetime.now(UTC)
    for owner, name, expiry in (
        (org_id, "acme.com", now + timedelta(hours=1)),
        (org_id, "expired.com", now - timedelta(hours=1)),
        (other_org_id, "other.com", now + timedelta(hours=1)),
    ):
        root = assets.add_root_domain(db_session, owner, name, actor_id=None)
        db_session.add(
            Verification(
                org_id=owner,
                asset_id=root.id,
                method=VerificationMethod.DNS_TXT,
                token=new_token(),
                status=VerificationStatus.VERIFIED,
                verified_at=now - timedelta(days=1),
                expires_at=expiry,
            )
        )
        db_session.commit()
    store = FakeArtifactStore()
    upload, jobs_by_stage = _upload_sample(db_session, store, org_id)
    payload = json.loads(_clean_payload())
    payload["references"] = [
        {"host": "api.acme.com", "scheme": "https", "port": 8443},
        {"host": "acme.com"},
        {"host": "api.notacme.com"},
        {"host": "api.expired.com"},
        {"host": "api.other.com"},
        {"host": "192.168.1.1", "in_config": True},
        {"host": "acme-artifacts", "scheme": "s3"},
    ]

    code_scans.run_code_scan(
        db_session,
        org_id,
        jobs_by_stage["analysis"].id,
        store=store,
        policy=POLICY_ZERO,
        registry=registry,
        gate=_gate(_FakeSandbox(SandboxResult(0, json.dumps(payload).encode()))),
        events=_RecordingEvents(),
        retry_allowed=True,
    )

    org_assets = {a.id: a for a in db_session.scalars(scoped(Asset, org_id))}
    root = next(a for a in org_assets.values() if a.value == "acme.com")
    added = {a.value: a for a in org_assets.values() if a.source == AssetSource.DISCOVERED}
    assert set(added) == {"api.acme.com", "https://api.acme.com:8443/"}
    assert added["api.acme.com"].type == AssetType.SUBDOMAIN
    assert all(asset.parent_id == root.id for asset in added.values())
    edges = db_session.scalars(scoped(AssetRelation, org_id)).all()
    assert {edge.to_asset_id for edge in edges} == {root.id, *(a.id for a in added.values())}
    assert all(
        edge.from_asset_id == upload.asset_id and edge.kind.value == "references" for edge in edges
    )
    assert not db_session.scalars(scoped(AssetRelation, other_org_id)).all()
    assert org_assets[upload.asset_id].details["static_references"] == {
        "info_only": [
            "192.168.1.1",
            "api.expired.com",
            "api.notacme.com",
            "api.other.com",
            "s3://acme-artifacts",
        ],
        "truncated": False,
    }
    assert (
        db_session.scalar(scoped(Finding, org_id).with_only_columns(Finding.rule_id))
        == "code.references.internal_host"
    )


def test_run_code_scan_keeps_artifact_when_retention_is_positive(db_session: Session) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload, jobs_by_stage = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    sandbox = _FakeSandbox(SandboxResult(0, _clean_payload()))

    code_scans.run_code_scan(
        db_session,
        org_id,
        jobs_by_stage["analysis"].id,
        store=store,
        policy=POLICY_KEEP,
        registry=registry,
        gate=_gate(sandbox),
        events=_RecordingEvents(),
        retry_allowed=True,
    )

    assert store.deleted == []
    assert upload.artifact_id not in store.staged
    assert db_session.get_one(Artifact, upload.artifact_id).deleted_at is None


@pytest.mark.parametrize("historical", [False, True], ids=["tree-only", "historical"])
def test_rescanning_clean_repo_only_fixes_tree_only_secrets(
    db_session: Session, historical: bool
) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    first_upload, first_jobs = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    raw_sha = hashlib.sha256(b"secret-material").hexdigest()
    payload = _ok_payload(sha256_hex=raw_sha)
    if historical:
        commit_sha = "ab" * 20
        scan = db_session.get_one(Scan, first_upload.scan_id)
        scan.stats = {
            **scan.stats,
            "commit_sha": commit_sha,
            "artifact_format": "git_pack",
            "history_depth": 2,
        }
        repos.authorize_fetched_repo_analysis(
            scan, artifact_id=first_upload.artifact_id, commit_sha=commit_sha
        )
        history_payload = json.loads(payload)
        history_payload.update(version=3, head_commit=commit_sha)
        history_payload["extraction"]["format"] = "git_pack"
        history_payload["findings"][0].update(rule="generic-api-key", commit_sha="cd" * 20)
        payload = json.dumps(history_payload).encode()
        db_session.commit()
    first_sandbox = _FakeSandbox(
        {
            "gitleaks": SandboxResult(0, payload),
            "trivy": SandboxResult(0, _clean_config_payload()),
            "osv-scanner": SandboxResult(0, _clean_deps_payload()),
            "opengrep": SandboxResult(0, _clean_sast_payload()),
        }
    )
    for scanner_name in repos.CODE_SCANNERS:
        code_scans.run_code_scan(
            db_session,
            org_id,
            first_jobs[scanner_name].id,
            store=store,
            policy=POLICY_KEEP,
            registry=registry,
            gate=_gate(first_sandbox),
            events=_RecordingEvents(),
            retry_allowed=True,
        )
    scan_diff.diff_scan(db_session, org_id, first_jobs["diff"].id, _RecordingEvents())
    jobs.mark_job_completed(db_session, org_id, first_jobs["diff"].id)
    scans.finalize_scan(
        db_session, FakeQueue(db_session), org_id, first_jobs["finalize"].id, _RecordingEvents()
    )

    second_upload, second_jobs = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    assert second_upload.asset_id == first_upload.asset_id
    second_sandbox = _FakeSandbox(
        {
            "gitleaks": SandboxResult(0, _clean_payload()),
            "trivy": SandboxResult(0, _clean_config_payload()),
            "osv-scanner": SandboxResult(0, _clean_deps_payload()),
            "opengrep": SandboxResult(0, _clean_sast_payload()),
        }
    )
    for scanner_name in repos.CODE_SCANNERS:
        code_scans.run_code_scan(
            db_session,
            org_id,
            second_jobs[scanner_name].id,
            store=store,
            policy=POLICY_KEEP,
            registry=registry,
            gate=_gate(second_sandbox),
            events=_RecordingEvents(),
            retry_allowed=True,
        )
    scan_diff.diff_scan(db_session, org_id, second_jobs["diff"].id, _RecordingEvents())

    finding = db_session.scalars(
        select(Finding).where(Finding.asset_id == first_upload.asset_id)
    ).one()
    assert finding.status is (FindingStatus.OPEN if historical else FindingStatus.FIXED)
    if historical:
        assert finding.severity is Severity.HIGH
        evidence = db_session.scalars(
            select(Evidence).where(Evidence.finding_id == finding.id)
        ).one()
        assert evidence.data["occurrences"][0]["commit_sha"] == "cd" * 20
        assert (
            db_session.get_one(Scan, first_upload.scan_id).stats["secrets_scan"]["history_scanned"]
            is True
        )


def test_rescanning_repo_updates_source_suppression_on_same_finding(db_session: Session) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    events = _RecordingEvents()
    raw_sha = hashlib.sha256(b"secret-material").hexdigest()
    finding_id = None
    # Absence does not auto-fix a source-suppressed finding. A live re-observation clears it.
    for payload, suppressed, count in (
        (_ok_payload(sha256_hex=raw_sha, suppressed=True), True, 1),
        (_clean_payload(), True, None),
        (_ok_payload(sha256_hex=raw_sha), False, 0),
    ):
        upload, stages = _upload_sample(db_session, store, org_id, POLICY_KEEP)
        sandbox = _FakeSandbox(
            {
                "gitleaks": SandboxResult(0, payload),
                "trivy": SandboxResult(0, _clean_config_payload()),
                "osv-scanner": SandboxResult(0, _clean_deps_payload()),
                "opengrep": SandboxResult(0, _clean_sast_payload()),
            }
        )
        for scanner_name in repos.CODE_SCANNERS:
            code_scans.run_code_scan(
                db_session,
                org_id,
                stages[scanner_name].id,
                store=store,
                policy=POLICY_KEEP,
                registry=registry,
                gate=_gate(sandbox),
                events=events,
                retry_allowed=True,
            )
        scan_diff.diff_scan(db_session, org_id, stages["diff"].id, events)
        jobs.mark_job_completed(db_session, org_id, stages["diff"].id)
        scans.finalize_scan(
            db_session, FakeQueue(db_session), org_id, stages["finalize"].id, events
        )
        finding = db_session.scalars(
            select(Finding).where(Finding.asset_id == upload.asset_id)
        ).one()
        if finding_id is None:
            finding_id = finding.id
        assert finding.id == finding_id
        assert finding.status is FindingStatus.OPEN
        assert finding.suppressed is suppressed
        assert finding.suppression_reason == ("gitleaksignore" if suppressed else None)
        if count is not None:
            assert (
                db_session.get_one(Scan, upload.scan_id).stats["secrets_scan"]["suppressed"]
                == count
            )


def test_tenant_isolation_blocks_foreign_artifact_wrong_kind_and_deleted_artifact(
    db_session: Session,
) -> None:
    org_a, org_b = _org(db_session, "org-a"), _org(db_session, "org-b")
    store = FakeArtifactStore()
    upload_a, _ = _upload_sample(db_session, store, org_a, POLICY_KEEP)
    upload_b, jobs_b = _upload_sample(db_session, store, org_b, POLICY_KEEP)

    db_session.get_one(Scan, upload_b.scan_id).stats = {
        "revision": "deadbeef",
        "artifact_id": str(upload_a.artifact_id),
    }
    db_session.commit()

    sandbox = _FakeSandbox(SandboxResult(0, _clean_payload()))
    code_scans.run_code_scan(
        db_session,
        org_b,
        jobs_b["analysis"].id,
        store=store,
        policy=POLICY_KEEP,
        registry=registry,
        gate=_gate(sandbox),
        events=_RecordingEvents(),
        retry_allowed=True,
    )

    assert sandbox.calls == []
    assert db_session.get_one(Job, jobs_b["analysis"].id).status == JobStatus.FAILED
    assert db_session.get_one(Scan, upload_b.scan_id).status == ScanStatus.FAILED

    # Wrong artifact kind (BINARY under a repo asset) must also fail closed.
    org_c = _org(db_session, "org-c")
    upload_c, jobs_c = _upload_sample(db_session, store, org_c, POLICY_KEEP)
    bin_art = store.put(org_c, uuid4(), io.BytesIO(b"\x7fELF"), max_bytes=1024)
    bin_row = Artifact(
        id=uuid4(),
        org_id=org_c,
        asset_id=upload_c.asset_id,
        kind=ArtifactKind.BINARY,
        sha256=bin_art.sha256,
        size_bytes=bin_art.size_bytes,
        storage_key=bin_art.storage_key,
        key_envelope=bin_art.key_envelope,
        delete_after=db_session.get_one(Artifact, upload_c.artifact_id).delete_after,
    )
    db_session.add(bin_row)
    db_session.get_one(Scan, upload_c.scan_id).stats = {
        "revision": bin_row.sha256,
        "artifact_id": str(bin_row.id),
    }
    db_session.commit()

    code_scans.run_code_scan(
        db_session,
        org_c,
        jobs_c["analysis"].id,
        store=store,
        policy=POLICY_KEEP,
        registry=registry,
        gate=_gate(sandbox),
        events=_RecordingEvents(),
        retry_allowed=True,
    )
    assert sandbox.calls == []
    assert db_session.get_one(Job, jobs_c["analysis"].id).status == JobStatus.FAILED
    assert db_session.get_one(Scan, upload_c.scan_id).status == ScanStatus.FAILED


def test_transient_error_retries_when_allowed_and_fails_scan_when_exhausted(
    db_session: Session,
) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload, jobs_by_stage = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    sandbox = _FakeSandbox(TransientJobError("busy"))

    with pytest.raises(TransientJobError):
        code_scans.run_code_scan(
            db_session,
            org_id,
            jobs_by_stage["analysis"].id,
            store=store,
            policy=POLICY_KEEP,
            registry=registry,
            gate=_gate(sandbox),
            events=_RecordingEvents(),
            retry_allowed=True,
        )
    assert upload.artifact_id not in store.staged
    assert db_session.get_one(Scan, upload.scan_id).status == ScanStatus.RUNNING

    code_scans.run_code_scan(
        db_session,
        org_id,
        jobs_by_stage["analysis"].id,
        store=store,
        policy=POLICY_KEEP,
        registry=registry,
        gate=_gate(sandbox),
        events=_RecordingEvents(),
        retry_allowed=False,
    )
    assert db_session.get_one(Job, jobs_by_stage["analysis"].id).status == JobStatus.FAILED
    assert db_session.get_one(Scan, upload.scan_id).status == ScanStatus.FAILED


def test_redelivery_after_completion_is_a_noop_and_does_not_re_run_sandbox(
    db_session: Session,
) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    _, jobs_by_stage = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    sandbox = _FakeSandbox(SandboxResult(0, _clean_payload()))

    code_scans.run_code_scan(
        db_session,
        org_id,
        jobs_by_stage["analysis"].id,
        store=store,
        policy=POLICY_KEEP,
        registry=registry,
        gate=_gate(sandbox),
        events=_RecordingEvents(),
        retry_allowed=True,
    )
    assert len(sandbox.calls) == 1

    # Redelivered after results committed: returns without re-running or marking skipped.
    code_scans.run_code_scan(
        db_session,
        org_id,
        jobs_by_stage["analysis"].id,
        store=store,
        policy=POLICY_KEEP,
        registry=registry,
        gate=_gate(sandbox),
        events=_RecordingEvents(),
        retry_allowed=True,
    )
    assert len(sandbox.calls) == 1
    assert db_session.get_one(Job, jobs_by_stage["analysis"].id).status == JobStatus.COMPLETED


def test_finalize_scan_never_completes_when_analysis_job_is_not_completed(
    db_session: Session,
) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload, jobs_by_stage = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    db_session.get_one(Job, jobs_by_stage["code.secrets"].id).status = JobStatus.SKIPPED
    db_session.get_one(Job, jobs_by_stage["code.config"].id).status = JobStatus.COMPLETED
    db_session.get_one(Job, jobs_by_stage["code.deps"].id).status = JobStatus.COMPLETED
    db_session.get_one(Job, jobs_by_stage["code.sast"].id).status = JobStatus.COMPLETED
    db_session.get_one(Job, jobs_by_stage["diff"].id).status = JobStatus.COMPLETED
    db_session.commit()

    scans.finalize_scan(
        db_session, FakeQueue(db_session), org_id, jobs_by_stage["finalize"].id, _RecordingEvents()
    )
    assert db_session.get_one(Scan, upload.scan_id).status == ScanStatus.FAILED


@pytest.mark.parametrize(
    "outcome",
    [
        SandboxResult(exit_code=None, stdout=b"", timed_out=True),
        SandboxResult(exit_code=None, stdout=b"", output_exceeded=True),
        SandboxError("The sandbox run failed."),
    ],
)
def test_timeout_oversized_and_sandbox_error_fail_job_and_scan_and_unstage(
    db_session: Session, outcome: SandboxResult | Exception
) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload, jobs_by_stage = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    sandbox = _FakeSandbox(outcome)

    code_scans.run_code_scan(
        db_session,
        org_id,
        jobs_by_stage["analysis"].id,
        store=store,
        policy=POLICY_KEEP,
        registry=registry,
        gate=_gate(sandbox),
        events=_RecordingEvents(),
        retry_allowed=True,
    )

    assert upload.artifact_id not in store.staged
    assert store.deleted == []
    assert db_session.get_one(Job, jobs_by_stage["analysis"].id).status == JobStatus.FAILED
    assert db_session.get_one(Scan, upload.scan_id).status == ScanStatus.FAILED


def test_repo_scans_stay_excluded_from_ai_summary_and_triage_drops_hashes(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload, jobs_by_stage = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    raw_sha = hashlib.sha256(b"secret-material").hexdigest()
    sandbox = _FakeSandbox(
        {
            "gitleaks": SandboxResult(0, _ok_payload(sha256_hex=raw_sha)),
            "trivy": SandboxResult(0, _clean_config_payload()),
            "osv-scanner": SandboxResult(0, _clean_deps_payload()),
            "opengrep": SandboxResult(0, _sast_finding_payload()),
        }
    )
    for scanner_name in repos.CODE_SCANNERS:
        code_scans.run_code_scan(
            db_session,
            org_id,
            jobs_by_stage[scanner_name].id,
            store=store,
            policy=POLICY_KEEP,
            registry=registry,
            gate=_gate(sandbox),
            events=_RecordingEvents(),
            retry_allowed=True,
        )
    scan_diff.diff_scan(db_session, org_id, jobs_by_stage["diff"].id, _RecordingEvents())
    jobs.mark_job_completed(db_session, org_id, jobs_by_stage["diff"].id)
    scans.finalize_scan(
        db_session, FakeQueue(db_session), org_id, jobs_by_stage["finalize"].id, _RecordingEvents()
    )

    assert triage.assets_to_triage(
        db_session, org_id, upload.scan_id, model="claude-sonnet-4-6", include_info=True
    ) == [upload.asset_id]
    planned = triage.build_asset_batch(
        db_session,
        org_id,
        upload.scan_id,
        upload.asset_id,
        model="claude-sonnet-4-6",
        include_info=True,
        code_snippets=True,
    )
    assert planned is not None
    prepared_text = "\n".join(m.content for m in prepare_triage(planned.batch).messages)
    assert raw_sha not in prepared_text
    assert "secret_hash" not in prepared_text
    assert summary.build_summary_input(db_session, org_id, upload.scan_id).findings == ()

    notified: list[tuple[UUID, UUID]] = []
    monkeypatch.setattr(
        notifications,
        "queue_scan_notification",
        lambda _session, _queue, o_id, s_id: notified.append((o_id, s_id)),
    )
    summary_job = Job(
        org_id=org_id,
        scan_id=upload.scan_id,
        stage=triage.SUMMARY_STAGE,
        status=JobStatus.QUEUED,
    )
    db_session.add(summary_job)
    db_session.commit()
    summary.run_summary(
        db_session,
        org_id,
        summary_job.id,
        make_settings(env="test"),
        retry_allowed=False,
        queue=FakeQueue(db_session),
    )
    assert db_session.get_one(Job, summary_job.id).status == JobStatus.SKIPPED
    assert notified == [(org_id, upload.scan_id)]


def _custom_sast_payload(
    findings: list[dict[str, object]],
    *,
    findings_truncated: bool = False,
    capped_rules: list[str] | None = None,
    scan_errors: int = 0,
    skipped_large: int = 0,
) -> bytes:
    return json.dumps(
        {
            "version": 1,
            "status": "ok",
            "engine": "opengrep",
            "engine_version": "2.0.0",
            "extraction": {
                "format": "zip",
                "files": 2,
                "total_bytes": 128,
                "skipped": 0,
                "skipped_sample": [],
            },
            "skipped_files": {
                "vendored": 0,
                "minified": 0,
                "generated": 0,
                "large": skipped_large,
            },
            "findings": findings,
            "findings_truncated": findings_truncated,
            "capped_rules": capped_rules or [],
            "scan_errors": scan_errors,
        }
    ).encode("utf-8")


def test_truncated_sast_scan_does_not_auto_fix_omitted_findings(db_session: Session) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    sqli = {
        "rule": "code.sast.sql_injection",
        "engine_rule": "python-sql-injection",
        "language": "python",
        "path": "z.py",
        "start_line": 10,
        "end_line": 10,
        "confidence": "high",
        "message": "SQL injection",
        "snippet": 'cursor.execute(f"SELECT {x}")',
        "snippet_truncated": False,
    }
    weak_crypto = {
        "rule": "code.sast.weak_crypto",
        "engine_rule": "python-weak-crypto",
        "language": "python",
        "path": "w.py",
        "start_line": 5,
        "end_line": 5,
        "confidence": "medium",
        "message": "Weak hash",
        "snippet": "hashlib.md5(data)",
        "snippet_truncated": False,
    }

    def _run_both(sast_bytes: bytes) -> repos.AssetUpload:
        upload, stages = _upload_sample(db_session, store, org_id, POLICY_KEEP)
        sb = _FakeSandbox(
            {
                "gitleaks": SandboxResult(0, _clean_payload()),
                "trivy": SandboxResult(0, _clean_config_payload()),
                "osv-scanner": SandboxResult(0, _clean_deps_payload()),
                "opengrep": SandboxResult(0, sast_bytes),
            }
        )
        for scanner_name in repos.CODE_SCANNERS:
            code_scans.run_code_scan(
                db_session,
                org_id,
                stages[scanner_name].id,
                store=store,
                policy=POLICY_KEEP,
                registry=registry,
                gate=_gate(sb),
                events=_RecordingEvents(),
                retry_allowed=True,
            )
        scan_diff.diff_scan(db_session, org_id, stages["diff"].id, _RecordingEvents())
        jobs.mark_job_completed(db_session, org_id, stages["diff"].id)
        scans.finalize_scan(
            db_session, FakeQueue(db_session), org_id, stages["finalize"].id, _RecordingEvents()
        )
        return upload

    # Scan 1: both SQLi and weak_crypto are observed.
    first = _run_both(_custom_sast_payload([sqli, weak_crypto]))

    # Scan 2: SQLi hits per-rule cap (z.py omitted), weak_crypto is uncapped and absent.
    other_sqli = {**sqli, "path": "a.py"}
    _run_both(
        _custom_sast_payload(
            [other_sqli],
            findings_truncated=True,
            capped_rules=["code.sast.sql_injection"],
        )
    )
    by_loc = {
        f.location: f.status
        for f in db_session.scalars(select(Finding).where(Finding.asset_id == first.asset_id)).all()
    }
    assert by_loc["z.py:10"] is FindingStatus.OPEN
    assert by_loc["w.py:5"] is FindingStatus.FIXED

    # Scan 3: repo-wide truncation (capped_rules empty, findings_truncated=True) preserves a.py too.
    _run_both(_custom_sast_payload([], findings_truncated=True, capped_rules=[]))
    by_loc_after = {
        f.location: f.status
        for f in db_session.scalars(select(Finding).where(Finding.asset_id == first.asset_id)).all()
    }
    assert by_loc_after["z.py:10"] is FindingStatus.OPEN
    assert by_loc_after["a.py:10"] is FindingStatus.OPEN

    # Scan 4: Opengrep report error (timeout/parse failure) with empty results also blocks auto-fix.
    _run_both(_custom_sast_payload([], findings_truncated=False, scan_errors=1))
    by_loc_err = {
        f.location: f.status
        for f in db_session.scalars(select(Finding).where(Finding.asset_id == first.asset_id)).all()
    }
    assert by_loc_err["z.py:10"] is FindingStatus.OPEN
    assert by_loc_err["a.py:10"] is FindingStatus.OPEN

    # Scan 5: Pruning an oversized source file (>512 KiB) also blocks auto-fix.
    _run_both(_custom_sast_payload([], findings_truncated=False, skipped_large=1))
    by_loc_large = {
        f.location: f.status
        for f in db_session.scalars(select(Finding).where(Finding.asset_id == first.asset_id)).all()
    }
    assert by_loc_large["z.py:10"] is FindingStatus.OPEN
    assert by_loc_large["a.py:10"] is FindingStatus.OPEN


def test_code_scan_requires_artifact_authorization_for_fetched_pack(db_session: Session) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload, pipeline = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    scan = db_session.get_one(Scan, upload.scan_id)
    scan.stats = {**scan.stats, "artifact_format": "git_pack", "commit_sha": "ab" * 20}
    db_session.commit()
    sandbox = _FakeSandbox(SandboxResult(0, _clean_payload()))

    code_scans.run_code_scan(
        db_session,
        org_id,
        pipeline["code.secrets"].id,
        store=store,
        policy=POLICY_KEEP,
        registry=registry,
        gate=_gate(sandbox),
        events=_RecordingEvents(),
        retry_allowed=False,
    )

    assert sandbox.calls == []
    assert db_session.get_one(Scan, upload.scan_id).status is ScanStatus.FAILED


def test_code_scan_requires_current_installation_access_for_authenticated_pack(
    db_session: Session,
) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload, pipeline = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    scan = db_session.get_one(Scan, upload.scan_id)
    scan.stats = {
        **scan.stats,
        "artifact_format": "git_pack",
        "commit_sha": "ab" * 20,
        "repo_installation_auth": True,
    }
    repos.authorize_fetched_repo_analysis(
        scan, artifact_id=upload.artifact_id, commit_sha="ab" * 20
    )
    db_session.commit()
    sandbox = _FakeSandbox(SandboxResult(0, _clean_payload()))

    code_scans.run_code_scan(
        db_session,
        org_id,
        pipeline["code.secrets"].id,
        store=store,
        policy=POLICY_KEEP,
        registry=registry,
        gate=_gate(sandbox),
        events=_RecordingEvents(),
        retry_allowed=False,
    )

    assert sandbox.calls == []
    assert db_session.get_one(Scan, upload.scan_id).status is ScanStatus.FAILED

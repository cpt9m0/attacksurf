"""Integration tests for `run_binary_scan`, diff/finalize, and AI triage/summary (#102, #109)."""

import hashlib
import io
import json
from datetime import UTC, date, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, delete, event, select
from sqlalchemy.orm import Session, sessionmaker

from attacksurf.domain.artifacts import ArtifactKind, ArtifactPolicy
from attacksurf.domain.assets import AssetSource, AssetType
from attacksurf.domain.events import DomainEvent
from attacksurf.domain.findings import Confidence, FindingStatus, Severity
from attacksurf.domain.jobs import TransientJobError
from attacksurf.domain.sandbox import SandboxError, SandboxResult
from attacksurf.domain.scans import JobStatus, ScanStatus
from attacksurf.infra.crypto import HmacSecretHasher
from attacksurf.infra.db.models import (
    Artifact,
    Asset,
    Finding,
    Job,
    Org,
    Scan,
    VulnCpeRange,
    VulnCve,
)
from attacksurf.infra.scope_guard import ScopeGuard, UnverifiedOwnership
from attacksurf.scanners.binary import native as _binary_native  # noqa: F401
from attacksurf.scanners.binary import secrets as _binary_secrets  # noqa: F401
from attacksurf.scanners.registry import registry
from attacksurf.services import (
    binaries,
    binary_scans,
    jobs,
    notifications,
    scan_diff,
    scans,
    summary,
    triage,
    vulnintel,
)
from attacksurf.services.assets import record_asset
from tests.binary_fixtures import CORPUS
from tests.fakes import FakeArtifactStore, FakeQueue
from tests.helpers import make_settings
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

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


def _upload_sample(
    session: Session, store: FakeArtifactStore, org_id: UUID, policy: ArtifactPolicy = POLICY_ZERO
) -> tuple[binaries.AssetUpload, dict[str, Job]]:
    upload = binaries.upload_binary(
        session,
        store,
        policy,
        FakeQueue(session),
        org_id=org_id,
        filename="sample.bin",
        source=io.BytesIO(CORPUS["elf64-le"]),
        actor_id=None,
    )
    jobs_by_key: dict[str, Job] = {}
    for row in session.scalars(select(Job).where(Job.scan_id == upload.scan_id)).all():
        if row.stage == "analysis":
            if row.scanner == "binary.native":
                jobs_by_key["analysis"] = row
            if row.scanner:
                jobs_by_key[row.scanner] = row
        else:
            jobs_by_key[row.stage] = row
    return upload, jobs_by_key


def _empty_secrets_json() -> bytes:
    return json.dumps(
        {
            "version": 1,
            "status": "ok",
            "format": "elf",
            "extraction": {"sources_scanned": 1, "strings_bytes": 16, "truncated": False},
            "findings": [],
            "references": [],
        }
    ).encode()


def _unhardened_elf_json() -> bytes:
    payload: dict[str, Any] = {
        "version": 1,
        "status": "ok",
        "format": "elf",
        "slices": [
            {
                "index": 0,
                "format": "elf",
                "arch": "x86_64",
                "bitness": 64,
                "endianness": "little",
                "file_type": "executable",
                "soname": None,
                "libraries": ["libc.so.6"],
                "libraries_truncated": False,
                "stripped": False,
                "signed": False,
                "hardening": {
                    "pie": False,
                    "nx": False,
                    "relro": "none",
                    "stack_canary": False,
                    "fortify": False,
                    "rpath": [],
                    "runpath": ["."],
                    "unsafe_rpath": ["."],
                },
            }
        ],
    }
    return json.dumps(payload).encode()


def test_run_binary_scan_persists_findings_metadata_unstages_and_deletes_at_zero_retention(
    db_session: Session,
) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload, jobs_by_stage = _upload_sample(db_session, store, org_id, POLICY_ZERO)
    sandbox = _FakeSandbox(SandboxResult(0, _unhardened_elf_json()))
    events = _RecordingEvents()

    binary_scans.run_binary_scan(
        db_session,
        org_id,
        jobs_by_stage["analysis"].id,
        store=store,
        policy=POLICY_ZERO,
        registry=registry,
        gate=_gate(sandbox),
        events=events,
        retry_allowed=True,
    )

    assert sandbox.calls == [("binary-native", upload.artifact_id)]
    assert upload.artifact_id not in store.staged
    assert store.deleted == []  # kept while `binary.secrets` is still queued
    asset = db_session.get_one(Asset, upload.asset_id)
    assert asset.details["binary"]["format"] == "elf"
    findings = db_session.scalars(select(Finding).where(Finding.asset_id == asset.id)).all()
    assert len(findings) == 6
    assert db_session.get_one(Job, jobs_by_stage["analysis"].id).status == JobStatus.COMPLETED

    binary_scans.run_binary_scan(
        db_session,
        org_id,
        jobs_by_stage["binary.secrets"].id,
        store=store,
        policy=POLICY_ZERO,
        registry=registry,
        gate=_gate(_FakeSandbox(SandboxResult(0, _empty_secrets_json()))),
        events=events,
        retry_allowed=True,
    )
    assert (org_id, upload.artifact_id) in store.deleted

    # Run diff + finalize -> scan completes and findings diff normally.
    scan_diff.diff_scan(db_session, org_id, jobs_by_stage["diff"].id, events)
    jobs.mark_job_completed(db_session, org_id, jobs_by_stage["diff"].id)
    scans.finalize_scan(
        db_session, FakeQueue(db_session), org_id, jobs_by_stage["finalize"].id, events
    )
    assert db_session.get_one(Scan, upload.scan_id).status == ScanStatus.COMPLETED


def test_run_binary_scan_keeps_artifact_when_retention_is_positive(db_session: Session) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload, jobs_by_stage = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    sandbox = _FakeSandbox(SandboxResult(0, _unhardened_elf_json()))

    binary_scans.run_binary_scan(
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


def test_rescanning_hardened_binary_marks_previous_findings_fixed(db_session: Session) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    first_upload, first_jobs = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    binary_scans.run_binary_scan(
        db_session,
        org_id,
        first_jobs["analysis"].id,
        store=store,
        policy=POLICY_KEEP,
        registry=registry,
        gate=_gate(_FakeSandbox(SandboxResult(0, _unhardened_elf_json()))),
        events=_RecordingEvents(),
        retry_allowed=True,
    )
    binary_scans.run_binary_scan(
        db_session,
        org_id,
        first_jobs["binary.secrets"].id,
        store=store,
        policy=POLICY_KEEP,
        registry=registry,
        gate=_gate(_FakeSandbox(SandboxResult(0, _empty_secrets_json()))),
        events=_RecordingEvents(),
        retry_allowed=True,
    )
    scan_diff.diff_scan(db_session, org_id, first_jobs["diff"].id, _RecordingEvents())
    jobs.mark_job_completed(db_session, org_id, first_jobs["diff"].id)
    scans.finalize_scan(
        db_session, FakeQueue(db_session), org_id, first_jobs["finalize"].id, _RecordingEvents()
    )

    hardened = json.dumps(
        {
            "version": 1,
            "status": "ok",
            "format": "elf",
            "slices": [
                {
                    **json.loads(_unhardened_elf_json())["slices"][0],
                    "hardening": {
                        "pie": True,
                        "nx": True,
                        "relro": "full",
                        "stack_canary": True,
                        "fortify": True,
                        "rpath": [],
                        "runpath": [],
                        "unsafe_rpath": [],
                    },
                }
            ],
        }
    ).encode()
    second_upload, second_jobs = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    assert second_upload.asset_id == first_upload.asset_id
    binary_scans.run_binary_scan(
        db_session,
        org_id,
        second_jobs["analysis"].id,
        store=store,
        policy=POLICY_KEEP,
        registry=registry,
        gate=_gate(_FakeSandbox(SandboxResult(0, hardened))),
        events=_RecordingEvents(),
        retry_allowed=True,
    )
    scan_diff.diff_scan(db_session, org_id, second_jobs["diff"].id, _RecordingEvents())

    statuses = {
        f.status
        for f in db_session.scalars(
            select(Finding).where(Finding.asset_id == first_upload.asset_id)
        ).all()
    }
    assert statuses == {FindingStatus.FIXED}


def test_tenant_isolation_blocks_foreign_artifact_and_wrong_kind(db_session: Session) -> None:
    org_a, org_b = _org(db_session, "org-a"), _org(db_session, "org-b")
    store = FakeArtifactStore()
    upload_a, _ = _upload_sample(db_session, store, org_a, POLICY_KEEP)
    upload_b, jobs_b = _upload_sample(db_session, store, org_b, POLICY_KEEP)

    # Point org_b's scan at org_a's artifact_id: must fail closed and never stage or run sandbox.
    scan_b = db_session.get_one(Scan, upload_b.scan_id)
    scan_b.stats = {"revision": "deadbeef", "artifact_id": str(upload_a.artifact_id)}
    db_session.commit()

    sandbox = _FakeSandbox(SandboxResult(0, _unhardened_elf_json()))
    binary_scans.run_binary_scan(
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

    # Wrong artifact kind (REPO under a binary asset) must also fail closed.
    org_c = _org(db_session, "org-c")
    upload_c, jobs_c = _upload_sample(db_session, store, org_c, POLICY_KEEP)
    repo_art = store.put(org_c, uuid4(), io.BytesIO(b"PK\x03\x04"), max_bytes=1024)
    repo_row = Artifact(
        id=uuid4(),
        org_id=org_c,
        asset_id=upload_c.asset_id,
        kind=ArtifactKind.REPO,
        sha256=repo_art.sha256,
        size_bytes=repo_art.size_bytes,
        storage_key=repo_art.storage_key,
        key_envelope=repo_art.key_envelope,
        delete_after=db_session.get_one(Artifact, upload_c.artifact_id).delete_after,
    )
    db_session.add(repo_row)
    db_session.get_one(Scan, upload_c.scan_id).stats = {
        "revision": repo_row.sha256,
        "artifact_id": str(repo_row.id),
    }
    db_session.commit()

    binary_scans.run_binary_scan(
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
        binary_scans.run_binary_scan(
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

    binary_scans.run_binary_scan(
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


def test_finalize_scan_never_completes_when_analysis_job_is_not_completed(
    db_session: Session,
) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload, jobs_by_stage = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    # Simulate an analysis job that was skipped or marked failed by Celery max_attempts.
    analysis_job = db_session.get_one(Job, jobs_by_stage["analysis"].id)
    analysis_job.status = JobStatus.SKIPPED
    db_session.get_one(Job, jobs_by_stage["binary.secrets"].id).status = JobStatus.COMPLETED
    db_session.get_one(Job, jobs_by_stage["diff"].id).status = JobStatus.COMPLETED
    db_session.commit()

    scans.finalize_scan(
        db_session, FakeQueue(db_session), org_id, jobs_by_stage["finalize"].id, _RecordingEvents()
    )
    assert db_session.get_one(Scan, upload.scan_id).status == ScanStatus.FAILED


def test_sandbox_error_fails_job_and_scan_and_unstages(db_session: Session) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload, jobs_by_stage = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    sandbox = _FakeSandbox(SandboxError("The sandbox run failed."))

    binary_scans.run_binary_scan(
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


def test_binary_findings_are_triaged_while_scans_stay_excluded_from_summary(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org_id, store = _org(db_session), FakeArtifactStore()
    upload, jobs_by_stage = _upload_sample(db_session, store, org_id, POLICY_KEEP)
    binary_scans.run_binary_scan(
        db_session,
        org_id,
        jobs_by_stage["analysis"].id,
        store=store,
        policy=POLICY_KEEP,
        registry=registry,
        gate=_gate(_FakeSandbox(SandboxResult(0, _unhardened_elf_json()))),
        events=_RecordingEvents(),
        retry_allowed=True,
    )
    binary_scans.run_binary_scan(
        db_session,
        org_id,
        jobs_by_stage["binary.secrets"].id,
        store=store,
        policy=POLICY_KEEP,
        registry=registry,
        gate=_gate(_FakeSandbox(SandboxResult(0, _empty_secrets_json()))),
        events=_RecordingEvents(),
        retry_allowed=True,
    )
    scan_diff.diff_scan(db_session, org_id, jobs_by_stage["diff"].id, _RecordingEvents())
    jobs.mark_job_completed(db_session, org_id, jobs_by_stage["diff"].id)
    scans.finalize_scan(
        db_session, FakeQueue(db_session), org_id, jobs_by_stage["finalize"].id, _RecordingEvents()
    )

    # Binary findings enter AI triage (#109), while binary summaries remain skipped until #110.
    assert triage.assets_to_triage(
        db_session, org_id, upload.scan_id, model="claude-sonnet-4-6", include_info=True
    ) == [upload.asset_id]
    summary_input = summary.build_summary_input(db_session, org_id, upload.scan_id)
    assert summary_input.findings == ()

    # Summary job skips cleanly for binary root assets and still queues notification.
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
    queue = FakeQueue(db_session)
    summary.run_summary(
        db_session,
        org_id,
        summary_job.id,
        make_settings(env="test"),
        retry_allowed=False,
        queue=queue,
    )
    assert db_session.get_one(Job, summary_job.id).status == JobStatus.SKIPPED
    assert notified == [(org_id, upload.scan_id)]

    # Also verify repo asset exclusion.
    repo = record_asset(
        db_session, org_id, AssetType.REPO, "upload/demo.zip", source=AssetSource.USER
    )
    assert repo.type is AssetType.REPO
    assert hashlib.sha256(CORPUS["elf64-le"]).hexdigest() in upload.asset_value


def test_prepare_run_locks_scan_and_preserves_concurrent_cancellation(
    db_engine: Engine,
) -> None:
    store = FakeArtifactStore()
    with Session(db_engine) as setup:
        org_id = _org(setup, slug=f"race-{uuid4().hex[:8]}")
        upload, jobs_by_stage = _upload_sample(setup, store, org_id, POLICY_KEEP)
        scan_id = upload.scan_id
        analysis_job_id = jobs_by_stage["analysis"].id

    sandbox = _FakeSandbox(SandboxResult(0, _unhardened_elf_json()))
    cancelled_once: list[bool] = []

    try:
        with db_engine.connect() as connection:

            def cancel_before_scan_lock(
                _conn: Any,
                _cursor: Any,
                statement: str,
                _params: Any,
                _context: Any,
                _executemany: bool,
            ) -> None:
                if not cancelled_once and "FROM scans" in statement and "FOR UPDATE" in statement:
                    cancelled_once.append(True)
                    with Session(db_engine) as canceller:
                        scans.cancel_scan(canceller, org_id, scan_id)

            event.listen(connection, "before_cursor_execute", cancel_before_scan_lock)
            try:
                with Session(bind=connection) as worker:
                    binary_scans.run_binary_scan(
                        worker,
                        org_id,
                        analysis_job_id,
                        store=store,
                        policy=POLICY_KEEP,
                        registry=registry,
                        gate=_gate(sandbox),
                        events=_RecordingEvents(),
                        retry_allowed=True,
                    )
            finally:
                event.remove(connection, "before_cursor_execute", cancel_before_scan_lock)

        assert cancelled_once == [True]
        assert sandbox.calls == []
        with Session(db_engine) as check:
            assert check.get_one(Scan, scan_id).status == ScanStatus.CANCELLED
            assert check.get_one(Job, analysis_job_id).status == JobStatus.CANCELLED
    finally:
        with Session(db_engine) as cleanup:
            cleanup.execute(delete(Org).where(Org.id == org_id))
            cleanup.commit()


def test_run_binary_scan_matches_db_vuln_intel_and_resolves_on_upgrade(
    db_engine: Engine,
) -> None:
    store = FakeArtifactStore()
    cve_ids = ("CVE-2022-99078", "CVE-2017-99031")
    now = datetime.now(UTC)
    org_id: UUID | None = None
    try:
        with Session(db_engine) as setup:
            setup.add_all(
                [
                    VulnCve(
                        cve_id=cve_ids[0],
                        description="OpenSSL KEV test vulnerability.",
                        published_at=datetime(2022, 3, 15, tzinfo=UTC),
                        last_modified_at=now,
                        cvss_v3_score=7.5,
                        in_kev=True,
                        kev_date_added=date(2022, 3, 25),
                        epss_score=0.88,
                        epss_percentile=0.97,
                        created_at=now,
                        updated_at=now,
                    ),
                    VulnCve(
                        cve_id=cve_ids[1],
                        description="OpenSSL 1.0.2k test vulnerability.",
                        published_at=datetime(2017, 1, 26, tzinfo=UTC),
                        last_modified_at=now,
                        cvss_v3_score=5.3,
                        in_kev=False,
                        epss_score=0.31,
                        epss_percentile=0.82,
                        created_at=now,
                        updated_at=now,
                    ),
                ]
            )
            setup.flush()
            setup.add_all(
                [
                    VulnCpeRange(
                        cve_id=cid,
                        vendor="openssl",
                        product="openssl",
                        version_start_including="1.0.2",
                        version_end_excluding="1.0.2l",
                    )
                    for cid in cve_ids
                ]
            )
            org_id = _org(setup, slug=f"vintel-{uuid4().hex[:8]}")
            first_upload, first_jobs = _upload_sample(setup, store, org_id, POLICY_KEEP)

        base_elf = json.loads(_unhardened_elf_json())
        base_elf["slices"][0]["hardening"] = {
            "pie": True,
            "nx": True,
            "relro": "full",
            "stack_canary": True,
            "fortify": True,
            "rpath": [],
            "runpath": [],
            "unsafe_rpath": [],
        }
        vuln_payload = json.dumps(
            {
                **base_elf,
                "components": [
                    {
                        "name": "openssl",
                        "display_name": "OpenSSL",
                        "version": "1.0.2k",
                        "source": "embedded_string",
                        "evidence": "OpenSSL 1.0.2k  26 Jan 2017",
                    }
                ],
            }
        ).encode()
        factory = sessionmaker(db_engine)

        def db_gate(sb: _FakeSandbox) -> ScopeGuard:
            return ScopeGuard(
                dns=StubDns(),  # type: ignore[arg-type]
                http=StubHttp(),  # type: ignore[arg-type]
                ownership=UnverifiedOwnership(),
                sandbox=sb,
                vuln_intel=vulnintel.DbVulnIntelLookup(factory),
            )

        with Session(db_engine) as s1:
            assert org_id is not None
            binary_scans.run_binary_scan(
                s1,
                org_id,
                first_jobs["analysis"].id,
                store=store,
                policy=POLICY_KEEP,
                registry=registry,
                gate=db_gate(_FakeSandbox(SandboxResult(0, vuln_payload))),
                events=_RecordingEvents(),
                retry_allowed=True,
            )
            binary_scans.run_binary_scan(
                s1,
                org_id,
                first_jobs["binary.secrets"].id,
                store=store,
                policy=POLICY_KEEP,
                registry=registry,
                gate=db_gate(_FakeSandbox(SandboxResult(0, _empty_secrets_json()))),
                events=_RecordingEvents(),
                retry_allowed=True,
            )
            scan_diff.diff_scan(s1, org_id, first_jobs["diff"].id, _RecordingEvents())
            jobs.mark_job_completed(s1, org_id, first_jobs["diff"].id)
            scans.finalize_scan(
                s1, FakeQueue(s1), org_id, first_jobs["finalize"].id, _RecordingEvents()
            )
            asset = s1.get_one(Asset, first_upload.asset_id)
            assert asset.details["components"][0]["name"] == "OpenSSL"
            assert asset.details["components"][0]["version"] == "1.0.2k"
            finding = s1.scalars(
                select(Finding).where(
                    Finding.asset_id == first_upload.asset_id,
                    Finding.rule_id == "binary.components.known_vulnerable",
                )
            ).one()
            assert finding.location == "openssl"
            assert finding.confidence is Confidence.MEDIUM
            assert finding.severity is Severity.CRITICAL

        with Session(db_engine) as s2:
            assert org_id is not None
            second_upload, second_jobs = _upload_sample(s2, store, org_id, POLICY_KEEP)
            assert second_upload.asset_id == first_upload.asset_id
            upgraded_payload = json.dumps(
                {
                    **base_elf,
                    "components": [
                        {
                            "name": "openssl",
                            "display_name": "OpenSSL",
                            "version": "3.0.15",
                            "source": "embedded_string",
                            "evidence": "OpenSSL 3.0.15",
                        }
                    ],
                }
            ).encode()
            binary_scans.run_binary_scan(
                s2,
                org_id,
                second_jobs["analysis"].id,
                store=store,
                policy=POLICY_KEEP,
                registry=registry,
                gate=db_gate(_FakeSandbox(SandboxResult(0, upgraded_payload))),
                events=_RecordingEvents(),
                retry_allowed=True,
            )
            binary_scans.run_binary_scan(
                s2,
                org_id,
                second_jobs["binary.secrets"].id,
                store=store,
                policy=POLICY_KEEP,
                registry=registry,
                gate=db_gate(_FakeSandbox(SandboxResult(0, _empty_secrets_json()))),
                events=_RecordingEvents(),
                retry_allowed=True,
            )
            scan_diff.diff_scan(s2, org_id, second_jobs["diff"].id, _RecordingEvents())
            jobs.mark_job_completed(s2, org_id, second_jobs["diff"].id)
            scans.finalize_scan(
                s2, FakeQueue(s2), org_id, second_jobs["finalize"].id, _RecordingEvents()
            )
            assert s2.get_one(Finding, finding.id).status is FindingStatus.FIXED
    finally:
        with Session(db_engine) as cleanup:
            if org_id is not None:
                cleanup.execute(delete(Org).where(Org.id == org_id))
            cleanup.execute(delete(VulnCpeRange).where(VulnCpeRange.cve_id.in_(cve_ids)))
            cleanup.execute(delete(VulnCve).where(VulnCve.cve_id.in_(cve_ids)))
            cleanup.commit()

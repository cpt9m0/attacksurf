"""Integration tests for OSV snapshot sync, CVE lookup enrichment, and `code.deps` scans (#93)."""

import fcntl
import hashlib
import io
import json
import os
import stat
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import IO
from uuid import UUID

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from attacksurf.domain.artifacts import ArtifactPolicy
from attacksurf.domain.events import DomainEvent
from attacksurf.domain.findings import Confidence, FindingStatus, Severity
from attacksurf.domain.osv import OSV_ECOSYSTEMS, OsvSyncError
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scans import JobStatus, ScanStatus
from attacksurf.infra.crypto import HmacSecretHasher
from attacksurf.infra.db.models import Asset, Finding, Job, Org, Scan, User, VulnCve, VulnSyncState
from attacksurf.infra.scope_guard import ScopeGuard, UnverifiedOwnership
from attacksurf.sandbox_tools import deps as deps_wrapper
from attacksurf.scanners.code import config as _code_config  # noqa: F401
from attacksurf.scanners.code import deps as _code_deps  # noqa: F401
from attacksurf.scanners.code import sast as _code_sast  # noqa: F401
from attacksurf.scanners.code import secrets as _code_secrets  # noqa: F401
from attacksurf.scanners.registry import registry
from attacksurf.services import (
    code_scans,
    jobs,
    osv,
    repos,
    scan_diff,
    scans,
    vulnintel,
)
from attacksurf.services import (
    findings as findings_service,
)
from tests.archive_fixtures import make_zip
from tests.fakes import FakeArtifactStore, FakeQueue
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "osv"
SNAPSHOT_FIXTURE = FIXTURES / "snapshot"
MULTI_REPO_FIXTURE = FIXTURES / "multi_ecosystem"
RECORDED_MULTI_REPORT = FIXTURES / "recorded_multi_ecosystem_report.json"
POLICY_KEEP = ArtifactPolicy(
    max_bytes=1024 * 1024, org_quota_bytes=4 * 1024 * 1024, retention_hours=24
)


class _FakeOsvDownloader:
    def __init__(
        self,
        blobs: dict[str, bytes],
        *,
        fail_ecosystem: str | None = None,
    ) -> None:
        self._blobs = blobs
        self._fail_ecosystem = fail_ecosystem
        self.urls: list[str] = []

    def download_to(self, url: str, dest: IO[bytes], *, max_bytes: int) -> tuple[int, str]:
        self.urls.append(url)
        eco = url.rsplit("/", 2)[-2]
        if eco == self._fail_ecosystem:
            raise OsvSyncError("Simulated upstream failure.")
        data = self._blobs[eco]
        if len(data) > max_bytes:
            raise OsvSyncError("OSV ecosystem archive exceeded the size cap.")
        dest.write(data)
        return len(data), hashlib.sha256(data).hexdigest()

    def close(self) -> None:
        pass


class _RecordingEvents:
    def __init__(self) -> None:
        self.events: list[DomainEvent] = []

    def publish(self, event: DomainEvent) -> None:
        self.events.append(event)


class _DispatchSandbox:
    def __init__(self, outputs: dict[str, SandboxResult]) -> None:
        self._outputs = outputs
        self.calls: list[tuple[str, UUID]] = []

    def run(self, analyzer: str, artifact_id: UUID) -> SandboxResult:
        self.calls.append((analyzer, artifact_id))
        return self._outputs[analyzer]


def _fixture_blobs() -> dict[str, bytes]:
    return {
        eco: (SNAPSHOT_FIXTURE / "osv-scalibr" / eco / "all.zip").read_bytes()
        for eco in OSV_ECOSYSTEMS
    }


def _org(session: Session, slug: str = "acme") -> UUID:
    org = Org(name=slug, slug=slug)
    session.add(org)
    session.commit()
    return org.id


def test_sync_osv_database_creates_atomic_snapshot_keeps_previous_and_records_state(
    db_session: Session, tmp_path: Path
) -> None:
    blobs = _fixture_blobs()
    client = _FakeOsvDownloader(blobs)
    t1 = datetime(2026, 12, 1, 3, 45, tzinfo=UTC)

    s1 = osv.sync_osv_database(db_session, client, root=tmp_path, now=t1)
    assert len(s1.ecosystems) == len(OSV_ECOSYSTEMS)
    assert len(s1.sha256) == 64

    current_link = tmp_path / "current"
    assert current_link.is_symlink()
    assert os.readlink(current_link) == f"snapshots/{s1.snapshot_id}"
    snap1_dir = current_link.resolve()
    assert stat.S_IMODE(snap1_dir.stat().st_mode) == 0o755
    pypi_zip = snap1_dir / "osv-scalibr" / "PyPI" / "all.zip"
    assert stat.S_IMODE(pypi_zip.stat().st_mode) == 0o644
    assert pypi_zip.read_bytes() == blobs["PyPI"]

    state = db_session.get_one(VulnSyncState, "osv")
    assert state.cursor_tag == s1.sha256
    assert state.records_processed == len(OSV_ECOSYSTEMS)

    # Second sync activates new snapshot while keeping previous one for in-flight jobs.
    s2 = osv.sync_osv_database(db_session, client, root=tmp_path, now=t1 + timedelta(days=1))
    assert os.readlink(current_link) == f"snapshots/{s2.snapshot_id}"
    assert (tmp_path / "snapshots" / s1.snapshot_id).is_dir()
    assert (tmp_path / "snapshots" / s2.snapshot_id).is_dir()

    # Third sync prunes the oldest snapshot (s1) while retaining s2 and s3.
    s3 = osv.sync_osv_database(db_session, client, root=tmp_path, now=t1 + timedelta(days=2))
    assert os.readlink(current_link) == f"snapshots/{s3.snapshot_id}"
    assert not (tmp_path / "snapshots" / s1.snapshot_id).exists()
    assert (tmp_path / "snapshots" / s2.snapshot_id).is_dir()
    assert (tmp_path / "snapshots" / s3.snapshot_id).is_dir()


def test_sync_osv_database_failure_leaves_previous_snapshot_intact_and_cleans_staging(
    db_session: Session, tmp_path: Path
) -> None:
    blobs = _fixture_blobs()
    t1 = datetime(2026, 12, 1, 3, 45, tzinfo=UTC)
    s1 = osv.sync_osv_database(db_session, _FakeOsvDownloader(blobs), root=tmp_path, now=t1)

    with pytest.raises(OsvSyncError, match="Simulated upstream failure"):
        osv.sync_osv_database(
            db_session,
            _FakeOsvDownloader(blobs, fail_ecosystem="Go"),
            root=tmp_path,
            now=t1 + timedelta(hours=1),
        )

    assert os.readlink(tmp_path / "current") == f"snapshots/{s1.snapshot_id}"
    staging = [p for p in (tmp_path / "snapshots").iterdir() if p.name.startswith(".staging-")]
    assert staging == []


def test_sync_osv_database_refuses_to_run_while_another_sync_holds_the_lock(
    db_session: Session, tmp_path: Path
) -> None:
    blobs = _fixture_blobs()
    client = _FakeOsvDownloader(blobs)
    t1 = datetime(2026, 12, 1, 3, 45, tzinfo=UTC)
    t2 = t1 + timedelta(hours=1)
    lock_path = tmp_path / ".sync.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    holder = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o644)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(OsvSyncError, match="already running"):
            osv.sync_osv_database(db_session, client, root=tmp_path, now=t2)
    finally:
        os.close(holder)

    assert client.urls == []
    assert db_session.get(VulnSyncState, "osv") is None

    # Once the lock is released the next run succeeds normally.
    summary = osv.sync_osv_database(db_session, client, root=tmp_path, now=t2)
    assert os.readlink(tmp_path / "current") == f"snapshots/{summary.snapshot_id}"


def _run_code_pipeline(
    db_session: Session,
    *,
    org_id: UUID,
    store: FakeArtifactStore,
    repo_zip: bytes,
    clean_secrets: bytes,
    deps_payload: dict[str, object],
) -> repos.AssetUpload:
    upload = repos.upload_repo_archive(
        db_session,
        store,
        POLICY_KEEP,
        FakeQueue(db_session),
        org_id=org_id,
        filename="multi.zip",
        source=io.BytesIO(repo_zip),
        actor_id=None,
    )
    all_jobs = list(
        db_session.scalars(select(Job).where(Job.scan_id == upload.scan_id).order_by(Job.id)).all()
    )
    analysis_by_scanner = {row.scanner: row for row in all_jobs if row.stage == "analysis"}
    stages = {row.stage: row for row in all_jobs if row.stage != "analysis"}

    class _SessionVulnIntel:
        def match_product(self, vendor: str, product: str, version: str):
            return vulnintel.match_product(db_session, vendor, product, version)

        def lookup_cves(self, cve_ids):
            return vulnintel.lookup_cves(db_session, cve_ids)

    clean_config = json.dumps(
        {
            "version": 1,
            "status": "ok",
            "extraction": {
                "format": "zip",
                "files": 4,
                "total_bytes": len(repo_zip),
                "skipped": 0,
                "skipped_sample": [],
            },
            "findings": [],
            "skipped_files": {"vendored": 0, "generated": 0, "minified": 0, "large": 0},
            "findings_truncated": False,
            "capped_rules": [],
        }
    ).encode("utf-8")
    clean_sast = json.dumps(
        {
            "version": 1,
            "status": "ok",
            "engine": "opengrep",
            "engine_version": "2.0.0",
            "extraction": {
                "format": "zip",
                "files": 4,
                "total_bytes": len(repo_zip),
                "skipped": 0,
                "skipped_sample": [],
            },
            "skipped_files": {"vendored": 0, "minified": 0, "generated": 0, "large": 0},
            "findings": [],
            "findings_truncated": False,
            "capped_rules": [],
        }
    ).encode("utf-8")
    sandbox = _DispatchSandbox(
        {
            "gitleaks": SandboxResult(0, clean_secrets),
            "trivy": SandboxResult(0, clean_config),
            "osv-scanner": SandboxResult(0, json.dumps(deps_payload).encode("utf-8")),
            "opengrep": SandboxResult(0, clean_sast),
        }
    )
    gate = ScopeGuard(
        dns=StubDns(),  # type: ignore[arg-type]
        http=StubHttp(),  # type: ignore[arg-type]
        ownership=UnverifiedOwnership(),
        sandbox=sandbox,
        secret_hasher=HmacSecretHasher(b"k" * 32),
        vuln_intel=_SessionVulnIntel(),
    )
    events = _RecordingEvents()
    for scanner_name in repos.CODE_SCANNERS:
        code_scans.run_code_scan(
            db_session,
            org_id,
            analysis_by_scanner[scanner_name].id,
            store=store,
            policy=POLICY_KEEP,
            registry=registry,
            gate=gate,
            events=events,
            retry_allowed=True,
        )
    scan_diff.diff_scan(db_session, org_id, stages["diff"].id, events)
    jobs.mark_job_completed(db_session, org_id, stages["diff"].id)
    scans.finalize_scan(db_session, FakeQueue(db_session), org_id, stages["finalize"].id, events)
    assert (
        db_session.get_one(Job, analysis_by_scanner["code.deps"].id).status == JobStatus.COMPLETED
    )
    return upload


def test_lookup_cves_enriches_code_deps_scan_and_rescan_dedupes_across_epss_drift(
    db_session: Session, tmp_path: Path
) -> None:
    db_session.add_all(
        [
            VulnCve(
                cve_id="CVE-2024-35195",
                description="Requests verify bug",
                cvss_v3_score=5.6,
                in_kev=True,
                kev_date_added=date(2024, 6, 15),
                epss_score=0.45,
                epss_percentile=0.91,
            ),
            VulnCve(
                cve_id="CVE-2021-44906",
                description="Minimist prototype pollution",
                cvss_v3_score=9.8,
                in_kev=False,
                epss_score=0.72,
                epss_percentile=0.98,
            ),
        ]
    )
    db_session.commit()

    looked_up = vulnintel.lookup_cves(db_session, ["cve-2024-35195", "CVE-2021-44906", "not-a-cve"])
    assert set(looked_up) == {"CVE-2024-35195", "CVE-2021-44906"}
    assert looked_up["CVE-2024-35195"].in_kev is True

    now = datetime.now(UTC)
    osv.sync_osv_database(db_session, _FakeOsvDownloader(_fixture_blobs()), root=tmp_path, now=now)
    fake_bin = tmp_path / "fake-osv.py"
    recorded = json.loads(RECORDED_MULTI_REPORT.read_text(encoding="utf-8"))
    fake_bin.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "out = sys.argv[sys.argv.index('--output-file') + 1]\n"
        f"open(out, 'w').write(json.dumps({recorded!r}))\n"
        "sys.exit(1)\n",
        encoding="utf-8",
    )
    fake_bin.chmod(0o755)

    repo_zip = make_zip([(p.name, p.read_bytes()) for p in sorted(MULTI_REPO_FIXTURE.iterdir())])
    art_file = tmp_path / "multi.zip"
    art_file.write_bytes(repo_zip)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    rc, deps_payload = deps_wrapper.scan_archive(
        art_file, scratch_dir=scratch, osv_bin=fake_bin, osv_db_dir=tmp_path, now=now
    )
    assert rc == 0

    clean_secrets = json.dumps(
        {
            "version": 2,
            "status": "ok",
            "suppressed": 0,
            "extraction": {
                "format": "zip",
                "files": 4,
                "total_bytes": len(repo_zip),
                "skipped": 0,
                "skipped_sample": [],
            },
            "findings": [],
        }
    ).encode("utf-8")

    org_id, store = _org(db_session), FakeArtifactStore()
    upload = _run_code_pipeline(
        db_session,
        org_id=org_id,
        store=store,
        repo_zip=repo_zip,
        clean_secrets=clean_secrets,
        deps_payload=deps_payload,
    )

    assert db_session.get_one(Scan, upload.scan_id).status == ScanStatus.COMPLETED
    asset = db_session.get_one(Asset, upload.asset_id)
    assert asset.details["deps_scan"]["ecosystems"] == ["Go", "PyPI", "npm"]
    by_loc = {
        f.location: f
        for f in db_session.scalars(select(Finding).where(Finding.asset_id == asset.id)).all()
    }
    assert set(by_loc) == {
        "PyPI:requests@2.31.0",
        "PyPI:urllib3@2.2.1",
        "npm:lodash@4.17.20",
        "npm:minimist@1.2.5",
        "Go:golang.org/x/net@0.20.0",
        "Go:golang.org/x/crypto@0.28.0",
    }
    assert by_loc["PyPI:requests@2.31.0"].severity == Severity.HIGH
    assert by_loc["PyPI:requests@2.31.0"].confidence == Confidence.HIGH
    assert by_loc["npm:minimist@1.2.5"].severity == Severity.CRITICAL

    # Accept risk on requests, drift EPSS score, rescan with new snapshot -> stays ACCEPTED_RISK!
    user = User(email="alice@example.com", password_hash="not-used")
    db_session.add(user)
    db_session.commit()
    findings_service.change_finding_status(
        db_session,
        org_id,
        by_loc["PyPI:requests@2.31.0"].id,
        FindingStatus.ACCEPTED_RISK,
        actor_id=user.id,
        comment="mitigated",
    )
    db_session.get_one(VulnCve, "CVE-2024-35195").epss_score = 0.89
    db_session.commit()

    deps_payload_2 = {
        **deps_payload,
        "osv_snapshot": {**deps_payload["osv_snapshot"], "sha256": "f" * 64},
    }
    _run_code_pipeline(
        db_session,
        org_id=org_id,
        store=store,
        repo_zip=repo_zip,
        clean_secrets=clean_secrets,
        deps_payload=deps_payload_2,
    )
    refreshed = db_session.get_one(Finding, by_loc["PyPI:requests@2.31.0"].id)
    assert refreshed.status == FindingStatus.ACCEPTED_RISK

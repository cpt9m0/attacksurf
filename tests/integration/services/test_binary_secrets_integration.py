"""Integration tests for `binary.secrets` persistence and asset graph links (#103)."""

import hashlib
import io
import json
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from attacksurf.domain.artifacts import ArtifactPolicy
from attacksurf.domain.assets import AssetSource, AssetType, RelationKind
from attacksurf.domain.events import DomainEvent
from attacksurf.domain.findings import FindingStatus, Severity
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scans import ScanStatus
from attacksurf.domain.verification import VerificationMethod, VerificationStatus, new_token
from attacksurf.infra.crypto import HmacSecretHasher
from attacksurf.infra.db.models import (
    Asset,
    AssetRelation,
    Evidence,
    Finding,
    Job,
    Org,
    Scan,
    Verification,
)
from attacksurf.infra.scope_guard import ScopeGuard, UnverifiedOwnership
from attacksurf.scanners.binary import native as _binary_native  # noqa: F401
from attacksurf.scanners.binary import secrets as _binary_secrets  # noqa: F401
from attacksurf.scanners.registry import registry
from attacksurf.services import assets, binaries, binary_scans, jobs, scan_diff, scans
from tests.binary_fixtures import CORPUS
from tests.fakes import FakeArtifactStore, FakeQueue
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

POLICY = ArtifactPolicy(max_bytes=1024 * 1024, org_quota_bytes=4 * 1024 * 1024, retention_hours=24)


class _FakeSandbox:
    def __init__(self, responses: dict[str, SandboxResult]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, UUID]] = []

    def run(self, analyzer: str, artifact_id: UUID) -> SandboxResult:
        self.calls.append((analyzer, artifact_id))
        return self.responses[analyzer]


class _RecordingEvents:
    def __init__(self) -> None:
        self.events: list[DomainEvent] = []

    def publish(self, event: DomainEvent) -> None:
        self.events.append(event)


def _org(session: Session, slug: str) -> UUID:
    org = Org(name=slug, slug=slug)
    session.add(org)
    session.commit()
    return org.id


def _verify_domain(session: Session, org_id: UUID, domain: str) -> Asset:
    asset = assets.record_asset(session, org_id, AssetType.DOMAIN, domain, source=AssetSource.USER)
    now = datetime.now(UTC)
    session.add(
        Verification(
            org_id=org_id,
            asset_id=asset.id,
            method=VerificationMethod.DNS_TXT,
            token=new_token(),
            status=VerificationStatus.VERIFIED,
            verified_at=now,
            expires_at=now + timedelta(days=30),
        )
    )
    session.commit()
    return asset


def _gate(sandbox: _FakeSandbox) -> ScopeGuard:
    return ScopeGuard(
        dns=StubDns(),  # type: ignore[arg-type]
        http=StubHttp(),  # type: ignore[arg-type]
        ownership=UnverifiedOwnership(),
        sandbox=sandbox,
        secret_hasher=HmacSecretHasher(b"s" * 32),
    )


def _ok_native_result() -> SandboxResult:
    return SandboxResult(
        0,
        json.dumps(
            {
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
                        "libraries": [],
                        "libraries_truncated": False,
                        "stripped": True,
                        "signed": False,
                        "hardening": {
                            "pie": True,
                            "nx": True,
                            "relro": "full",
                            "stack_canary": None,
                            "fortify": None,
                            "rpath": [],
                            "runpath": [],
                            "unsafe_rpath": [],
                        },
                    }
                ],
            }
        ).encode(),
    )


def _run_full_binary_scan(
    session: Session,
    org_id: UUID,
    store: FakeArtifactStore,
    secrets_payload: dict[str, object],
) -> tuple[binaries.AssetUpload, _RecordingEvents]:
    upload = binaries.upload_binary(
        session,
        store,
        POLICY,
        FakeQueue(session),
        org_id=org_id,
        filename="client.bin",
        source=io.BytesIO(CORPUS["elf64-le"]),
        actor_id=None,
    )
    scan_jobs = session.scalars(select(Job).where(Job.scan_id == upload.scan_id)).all()
    analysis_jobs = [row for row in scan_jobs if row.stage == "analysis"]
    by_stage = {row.stage: row for row in scan_jobs if row.stage != "analysis"}
    events = _RecordingEvents()
    gate = _gate(
        _FakeSandbox(
            {
                "binary-native": _ok_native_result(),
                "binary-secrets": SandboxResult(0, json.dumps(secrets_payload).encode()),
            }
        )
    )
    for job in analysis_jobs:
        binary_scans.run_binary_scan(
            session,
            org_id,
            job.id,
            store=store,
            policy=POLICY,
            registry=registry,
            gate=gate,
            events=events,
            retry_allowed=True,
        )
    scan_diff.diff_scan(session, org_id, by_stage["diff"].id, events)
    jobs.mark_job_completed(session, org_id, by_stage["diff"].id)
    scans.finalize_scan(session, FakeQueue(session), org_id, by_stage["finalize"].id, events)
    return upload, events


def test_binary_secrets_persists_redacted_secrets_links_verified_roots_and_isolates_tenants(
    db_session: Session,
) -> None:
    org_a = _org(db_session, "org-a")
    org_b = _org(db_session, "org-b")
    store = FakeArtifactStore()

    verified_a = _verify_domain(db_session, org_a, "acme.example")
    _verify_domain(db_session, org_b, "beta.example")

    raw_secret = "AKIA" + "SYNTHETICKEY1234"
    raw_sha = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
    payload = {
        "version": 1,
        "status": "ok",
        "format": "elf",
        "extraction": {"sources_scanned": 2, "strings_bytes": 256, "truncated": False},
        "findings": [
            {
                "rule": "aws-access-token",
                "source": ".rodata",
                "encoding": "ascii",
                "preview": f"{raw_secret[:4]}…{raw_secret[-4:]}",
                "sha256": raw_sha,
            }
        ],
        "references": [
            {"host": "api.acme.example", "scheme": "https", "port": None, "in_config": False},
            {"host": "api.beta.example", "scheme": "https", "port": None, "in_config": False},
            {"host": "legacy.acme.example", "scheme": "http", "port": 8080, "in_config": True},
            {"host": "cdn.thirdparty.org", "scheme": "https", "port": None, "in_config": False},
            {"host": "10.0.1.5", "scheme": None, "port": None, "in_config": True},
        ],
    }

    upload_a, _ = _run_full_binary_scan(db_session, org_a, store, payload)
    assert db_session.get_one(Scan, upload_a.scan_id).status == ScanStatus.COMPLETED

    # 1. Secret finding is redacted and never stores raw secret or unkeyed SHA-256.
    findings_a = db_session.scalars(
        select(Finding).where(Finding.org_id == org_a, Finding.asset_id == upload_a.asset_id)
    ).all()
    by_rule = {f.rule_id: f for f in findings_a}
    assert set(by_rule) == {
        "binary.secrets.aws_access_key",
        "binary.references.internal_host",
        "binary.network.cleartext_endpoint",
    }
    secret_finding = by_rule["binary.secrets.aws_access_key"]
    assert raw_sha not in secret_finding.location
    ev_rows = db_session.scalars(
        select(Evidence).where(Evidence.finding_id == secret_finding.id)
    ).all()
    ev_dump = json.dumps([e.data for e in ev_rows])
    assert raw_secret not in ev_dump
    assert raw_sha not in ev_dump

    assert by_rule["binary.references.internal_host"].severity is Severity.INFO
    assert by_rule["binary.network.cleartext_endpoint"].severity is Severity.INFO

    # 2. Only verified org_a root produces discovered assets + REFERENCES relations.
    discovered_a = db_session.scalars(
        select(Asset).where(Asset.org_id == org_a, Asset.parent_id == verified_a.id)
    ).all()
    assert {(a.type, a.value) for a in discovered_a} == {
        (AssetType.SUBDOMAIN, "api.acme.example"),
        (AssetType.URL, "https://api.acme.example/"),
        (AssetType.SUBDOMAIN, "legacy.acme.example"),
        (AssetType.URL, "http://legacy.acme.example:8080/"),
    }
    all_a_values = {
        a.value for a in db_session.scalars(select(Asset).where(Asset.org_id == org_a)).all()
    }
    assert "api.beta.example" not in all_a_values
    assert "cdn.thirdparty.org" not in all_a_values

    edges = db_session.scalars(
        select(AssetRelation).where(
            AssetRelation.org_id == org_a,
            AssetRelation.from_asset_id == upload_a.asset_id,
            AssetRelation.kind == RelationKind.REFERENCES,
        )
    ).all()
    assert len(edges) == 4
    bin_asset = db_session.get_one(Asset, upload_a.asset_id)
    assert set(bin_asset.details["static_references"]["info_only"]) == {
        "10.0.1.5",
        "https://api.beta.example",
        "https://cdn.thirdparty.org",
    }

    # 3. Suppression stability & deduplication when the secret moves across sections on rescan.
    secret_finding.status = FindingStatus.FALSE_POSITIVE
    db_session.commit()

    moved_payload = {
        **payload,
        "findings": [
            {
                "rule": "aws-access-token",
                "source": ".data",
                "encoding": "utf-16le",
                "preview": f"{raw_secret[:4]}…{raw_secret[-4:]}",
                "sha256": raw_sha,
            }
        ],
    }
    upload_a2, _ = _run_full_binary_scan(db_session, org_a, store, moved_payload)
    assert upload_a2.asset_id == upload_a.asset_id
    db_session.refresh(secret_finding)
    assert secret_finding.status is FindingStatus.FALSE_POSITIVE
    assert (
        len(
            db_session.scalars(
                select(Finding).where(
                    Finding.org_id == org_a,
                    Finding.asset_id == upload_a.asset_id,
                    Finding.rule_id == "binary.secrets.aws_access_key",
                )
            ).all()
        )
        == 1
    )

    # 4. Tenant isolation: org_b hashes secrets differently and never links org_a roots.
    upload_b, _ = _run_full_binary_scan(db_session, org_b, store, payload)
    finding_b = db_session.scalars(
        select(Finding).where(
            Finding.org_id == org_b,
            Finding.asset_id == upload_b.asset_id,
            Finding.rule_id == "binary.secrets.aws_access_key",
        )
    ).one()
    assert finding_b.location != secret_finding.location

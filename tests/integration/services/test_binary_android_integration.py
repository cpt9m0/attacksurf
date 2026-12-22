"""Integration tests for `binary.android` persistence, deep links, and ref merging (#105)."""

import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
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
    Finding,
    Job,
    Org,
    Scan,
    Verification,
)
from attacksurf.infra.scope_guard import ScopeGuard, UnverifiedOwnership
from attacksurf.scanners.binary import android as _binary_android  # noqa: F401
from attacksurf.scanners.binary import android_sdks as _binary_android_sdks  # noqa: F401
from attacksurf.scanners.binary import ios as _binary_ios  # noqa: F401
from attacksurf.scanners.binary import native as _binary_native  # noqa: F401
from attacksurf.scanners.binary import secrets as _binary_secrets  # noqa: F401
from attacksurf.scanners.registry import registry
from attacksurf.services import assets, binaries, binary_scans, jobs, scan_diff, scans
from tests.fakes import FakeArtifactStore, FakeQueue
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

ROOT = Path(__file__).resolve().parents[3]
APK_FIXTURES = ROOT / "tests" / "fixtures" / "binary_android"
POLICY_ZERO = ArtifactPolicy(
    max_bytes=4 * 1024 * 1024, org_quota_bytes=16 * 1024 * 1024, retention_hours=0
)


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


def _android_sdks_res(
    *,
    snapshot_id: str = "20261201T034500Z-fixture1",
    sha256: str = "b" * 64,
) -> SandboxResult:
    return SandboxResult(
        0,
        json.dumps(
            {
                "version": 1,
                "status": "ok",
                "format": "apk",
                "android_sdks": {
                    "osv_snapshot": {
                        "snapshot_id": snapshot_id,
                        "synced_at": datetime.now(UTC).isoformat(),
                        "sha256": sha256,
                    },
                    "build_metadata": {
                        "agp_version": "8.3.1",
                        "build_system": "Gradle",
                        "build_system_version": None,
                        "kotlin_version": None,
                    },
                    "sdks": [
                        {
                            "name": "OkHttp",
                            "package": "com.squareup.okhttp3:okhttp",
                            "versions": ["4.9.1"],
                            "category": "networking",
                            "is_tracker": False,
                            "sources": ["meta_inf_version"],
                            "evidence_paths": ["META-INF/com.squareup.okhttp3_okhttp.version"],
                        },
                        {
                            "name": "Firebase Analytics",
                            "package": "com.google.firebase:firebase-analytics",
                            "versions": [],
                            "category": "analytics",
                            "is_tracker": True,
                            "sources": ["dex_package"],
                            "evidence_paths": ["classes.dex"],
                        },
                    ],
                    "sdks_truncated": False,
                    "vulnerable_packages": [
                        {
                            "ecosystem": "Maven",
                            "name": "com.squareup.okhttp3:okhttp",
                            "version": "4.9.1",
                            "advisories": [
                                {
                                    "id": "GHSA-3cqm-mf7h-prrj",
                                    "aliases": ["CVE-2021-0341"],
                                    "fixed_versions": ["4.9.2"],
                                    "cvss_score": 7.5,
                                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                    "summary": "Square OkHttp can accept the wrong certificate",
                                }
                            ],
                        }
                    ],
                },
            }
        ).encode(),
    )


def test_apk_scan_persists_android_findings_links_verified_deeplinks_and_merges_refs(
    db_session: Session,
) -> None:
    org_a = _org(db_session, "org-a")
    org_b = _org(db_session, "org-b")
    verified_a = _verify_domain(db_session, org_a, "acme.example")
    _verify_domain(db_session, org_b, "beta.example")
    store = FakeArtifactStore()
    apk_bytes = (APK_FIXTURES / "apk_vulnerable.apk").read_bytes()

    upload = binaries.upload_binary(
        db_session,
        store,
        POLICY_ZERO,
        FakeQueue(db_session),
        org_id=org_a,
        filename="vulnerable.apk",
        source=io.BytesIO(apk_bytes),
        actor_id=None,
    )
    scan_jobs = db_session.scalars(select(Job).where(Job.scan_id == upload.scan_id)).all()
    analysis_jobs = {row.scanner: row for row in scan_jobs if row.stage == "analysis"}
    by_stage = {row.stage: row for row in scan_jobs if row.stage != "analysis"}
    assert set(analysis_jobs) == {
        "binary.native",
        "binary.secrets",
        "binary.android",
        "binary.android.sdks",
        "binary.ios",
    }

    native_res = SandboxResult(
        0,
        json.dumps(
            {
                "version": 1,
                "status": "ok",
                "format": "apk",
                "slices": [
                    {
                        "index": 0,
                        "format": "elf",
                        "arch": "arm64",
                        "bitness": 64,
                        "endianness": "little",
                        "file_type": "shared_library",
                        "abi": "arm64-v8a",
                        "path": "lib/arm64-v8a/libunhardened.so",
                        "soname": "libnative.so",
                        "libraries": ["libc.so"],
                        "libraries_truncated": False,
                        "stripped": True,
                        "signed": False,
                        "hardening": {
                            "pie": None,
                            "nx": False,
                            "relro": "none",
                            "stack_canary": False,
                            "fortify": False,
                            "rpath": [],
                            "runpath": ["/tmp/evil"],  # noqa: S108
                            "unsafe_rpath": ["/tmp/evil"],  # noqa: S108
                        },
                    }
                ],
                "components": [],
            }
        ).encode(),
    )
    secrets_res = SandboxResult(
        0,
        json.dumps(
            {
                "version": 1,
                "status": "ok",
                "format": "apk",
                "extraction": {"sources_scanned": 1, "strings_bytes": 128, "truncated": False},
                "findings": [],
                "references": [
                    {
                        "host": "api.acme.example",
                        "scheme": "https",
                        "port": None,
                        "in_config": True,
                    },
                    {
                        "host": "secret.thirdparty.org",
                        "scheme": "https",
                        "port": None,
                        "in_config": True,
                    },
                ],
            }
        ).encode(),
    )
    android_res = SandboxResult(
        0,
        json.dumps(
            {
                "version": 1,
                "status": "ok",
                "format": "apk",
                "android": {
                    "package": "com.acme.vulnerable",
                    "version_code": "1",
                    "version_name": "1.0.0",
                    "min_sdk": 21,
                    "target_sdk": 27,
                    "effective_target_sdk": 27,
                    "permissions": ["android.permission.CAMERA"],
                    "permissions_truncated": False,
                    "dangerous_permissions": ["android.permission.CAMERA"],
                    "debuggable": True,
                    "allow_backup": True,
                    "data_extraction_rules": False,
                    "uses_cleartext_traffic": True,
                    "network_security_config_ref": "@7F010000",
                    "network_security_config": {
                        "config_path": "res/xml/network_security_config.xml",
                        "parsed": True,
                        "base_cleartext_permitted": True,
                        "base_trusts_user_cas": True,
                        "cleartext_domains": [],
                        "user_ca_domains": [],
                        "debug_overrides_user_cas": False,
                    },
                    "exported_components": [
                        {
                            "kind": "service",
                            "name": "com.acme.vulnerable.SyncService",
                            "permission": None,
                            "read_permission": None,
                            "write_permission": None,
                            "protected": False,
                            "is_launcher": False,
                            "explicit_exported": True,
                        },
                        {
                            "kind": "provider",
                            "name": "com.acme.vulnerable.DataProvider",
                            "permission": None,
                            "read_permission": None,
                            "write_permission": None,
                            "protected": False,
                            "is_launcher": False,
                            "explicit_exported": True,
                        },
                    ],
                    "exported_components_truncated": False,
                    "deep_links": [
                        {
                            "component": "com.acme.vulnerable.DeepLinkActivity",
                            "scheme": "https",
                            "host": "app.acme.example",
                            "port": None,
                            "auto_verify": True,
                        },
                        {
                            "component": "com.acme.vulnerable.DeepLinkActivity",
                            "scheme": "https",
                            "host": "app.beta.example",
                            "port": None,
                            "auto_verify": False,
                        },
                    ],
                    "deep_links_truncated": False,
                    "signing": {
                        "signed": True,
                        "schemes": ["v1"],
                        "certificates": [
                            {
                                "sha256": "a" * 64,
                                "subject": "Common Name: Android Debug",
                                "issuer": "Common Name: Android Debug",
                                "not_before": "2026-01-01T00:00:00+00:00",
                                "not_after": "2035-12-30T00:00:00+00:00",
                                "self_signed": True,
                                "is_debug": True,
                            }
                        ],
                    },
                },
            }
        ).encode(),
    )
    android_sdks_res = _android_sdks_res()
    ios_res = SandboxResult(
        0, json.dumps({"version": 1, "status": "ok", "format": "apk", "ios": None}).encode()
    )
    gate = _gate(
        _FakeSandbox(
            {
                "binary-native": native_res,
                "binary-secrets": secrets_res,
                "binary-android": android_res,
                "binary-android-sdks": android_sdks_res,
                "binary-ios": ios_res,
            }
        )
    )
    events = _RecordingEvents()

    # Run first 4 jobs: artifact must stay until the 5th analysis job completes.
    for name in ("binary.native", "binary.secrets", "binary.android", "binary.android.sdks"):
        binary_scans.run_binary_scan(
            db_session,
            org_a,
            analysis_jobs[name].id,
            store=store,
            policy=POLICY_ZERO,
            registry=registry,
            gate=gate,
            events=events,
            retry_allowed=True,
        )
        assert store.deleted == []

    binary_scans.run_binary_scan(
        db_session,
        org_a,
        analysis_jobs["binary.ios"].id,
        store=store,
        policy=POLICY_ZERO,
        registry=registry,
        gate=gate,
        events=events,
        retry_allowed=True,
    )
    assert (org_a, upload.artifact_id) in store.deleted

    scan_diff.diff_scan(db_session, org_a, by_stage["diff"].id, events)
    jobs.mark_job_completed(db_session, org_a, by_stage["diff"].id)
    scans.finalize_scan(db_session, FakeQueue(db_session), org_a, by_stage["finalize"].id, events)
    assert db_session.get_one(Scan, upload.scan_id).status == ScanStatus.COMPLETED

    findings = db_session.scalars(
        select(Finding).where(Finding.org_id == org_a, Finding.asset_id == upload.asset_id)
    ).all()
    by_key = {(f.rule_id, f.location): f for f in findings}
    assert (
        by_key[
            ("binary.android.exported_component", "provider:com.acme.vulnerable.DataProvider")
        ].severity
        is Severity.HIGH
    )
    assert (
        by_key[
            ("binary.android.exported_component", "service:com.acme.vulnerable.SyncService")
        ].severity
        is Severity.MEDIUM
    )
    assert ("binary.hardening.no_nx", "lib/arm64-v8a/libunhardened.so") in by_key
    assert (
        by_key[
            ("binary.android.vulnerable_library", "Maven:com.squareup.okhttp3:okhttp@4.9.1")
        ].severity
        is Severity.HIGH
    )

    # Verified org_a root gains both binary.secrets (api.acme.example) and binary.android
    # (app.acme.example) discovered assets and edges; org_b's app.beta.example stays isolated.
    discovered_a = db_session.scalars(
        select(Asset).where(Asset.org_id == org_a, Asset.parent_id == verified_a.id)
    ).all()
    assert {(a.type, a.value) for a in discovered_a} == {
        (AssetType.SUBDOMAIN, "api.acme.example"),
        (AssetType.URL, "https://api.acme.example/"),
        (AssetType.SUBDOMAIN, "app.acme.example"),
        (AssetType.URL, "https://app.acme.example/"),
    }
    edges = db_session.scalars(
        select(AssetRelation).where(
            AssetRelation.org_id == org_a,
            AssetRelation.from_asset_id == upload.asset_id,
            AssetRelation.kind == RelationKind.REFERENCES,
        )
    ).all()
    assert len(edges) == 4

    bin_asset = db_session.get_one(Asset, upload.asset_id)
    assert bin_asset.details["android"]["package"] == "com.acme.vulnerable"
    assert bin_asset.details["android_sdks"]["summary"]["tracker_count"] == 1
    assert bin_asset.details["android_sdks"]["summary"]["vulnerable_sdks"] == 1
    assert set(bin_asset.details["static_references"]["info_only"]) == {
        "https://app.beta.example",
        "https://secret.thirdparty.org",
    }


def test_vulnerable_library_suppression_survives_osv_snapshot_refresh(
    db_session: Session,
) -> None:
    org_id = _org(db_session, "org-suppress")
    store = FakeArtifactStore()
    apk_bytes = (APK_FIXTURES / "apk_sdks.apk").read_bytes()
    events = _RecordingEvents()

    first = binaries.upload_binary(
        db_session,
        store,
        POLICY_ZERO,
        FakeQueue(db_session),
        org_id=org_id,
        filename="sdks.apk",
        source=io.BytesIO(apk_bytes),
        actor_id=None,
    )
    first_jobs = {
        row.scanner: row
        for row in db_session.scalars(select(Job).where(Job.scan_id == first.scan_id)).all()
        if row.stage == "analysis"
    }
    binary_scans.run_binary_scan(
        db_session,
        org_id,
        first_jobs["binary.android.sdks"].id,
        store=store,
        policy=POLICY_ZERO,
        registry=registry,
        gate=_gate(_FakeSandbox({"binary-android-sdks": _android_sdks_res()})),
        events=events,
        retry_allowed=True,
    )
    vuln_finding = db_session.scalars(
        select(Finding).where(
            Finding.org_id == org_id,
            Finding.rule_id == "binary.android.vulnerable_library",
        )
    ).one()
    vuln_finding.status = FindingStatus.ACCEPTED_RISK
    db_session.commit()

    rescan = binaries.upload_binary(
        db_session,
        store,
        POLICY_ZERO,
        FakeQueue(db_session),
        org_id=org_id,
        filename="sdks.apk",
        source=io.BytesIO(apk_bytes),
        actor_id=None,
    )
    rescan_jobs = {
        row.scanner: row
        for row in db_session.scalars(select(Job).where(Job.scan_id == rescan.scan_id)).all()
        if row.stage == "analysis"
    }
    binary_scans.run_binary_scan(
        db_session,
        org_id,
        rescan_jobs["binary.android.sdks"].id,
        store=store,
        policy=POLICY_ZERO,
        registry=registry,
        gate=_gate(
            _FakeSandbox(
                {
                    "binary-android-sdks": _android_sdks_res(
                        snapshot_id="20261202T000000Z-fixture2", sha256="c" * 64
                    )
                }
            )
        ),
        events=events,
        retry_allowed=True,
    )
    db_session.refresh(vuln_finding)
    assert vuln_finding.status is FindingStatus.ACCEPTED_RISK

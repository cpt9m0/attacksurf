"""Integration tests for `binary.ios` persistence, Associated Domains, and ref merging (#107)."""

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
from attacksurf.domain.findings import Confidence, Severity
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scans import ScanStatus
from attacksurf.domain.verification import VerificationMethod, VerificationStatus, new_token
from attacksurf.domain.vulnintel import ProductVulnerability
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
IPA_FIXTURES = ROOT / "tests" / "fixtures" / "binary_ios"
POLICY_ZERO = ArtifactPolicy(
    max_bytes=4 * 1024 * 1024, org_quota_bytes=16 * 1024 * 1024, retention_hours=0
)


class _FakeSandbox:
    def __init__(self, responses: dict[str, SandboxResult]) -> None:
        self.responses = responses

    def run(self, analyzer: str, artifact_id: UUID) -> SandboxResult:
        del artifact_id
        return self.responses[analyzer]


class _FakeVulnIntel:
    def match_product(
        self, vendor: str, product: str, version: str
    ) -> tuple[ProductVulnerability, ...]:
        if (vendor, product, version) == ("openssl", "openssl", "1.0.2k"):
            return (
                ProductVulnerability(
                    cve_id="CVE-2022-0778",
                    description="OpenSSL infinite loop",
                    published_at=datetime(2022, 3, 15, tzinfo=UTC),
                    cvss_v3_score=7.5,
                    cvss_v3_vector=None,
                    cvss_v4_score=None,
                    cvss_v4_vector=None,
                    in_kev=False,
                    kev_date_added=None,
                    epss_score=0.5,
                    epss_percentile=0.9,
                ),
            )
        return ()

    def lookup_cves(self, cve_ids: object) -> dict[str, ProductVulnerability]:
        del cve_ids
        return {}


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
        vuln_intel=_FakeVulnIntel(),
    )


def test_ipa_scan_persists_ios_findings_framework_cves_and_tenant_isolated_assoc_domains(
    db_session: Session,
) -> None:
    org_a = _org(db_session, "org-ios-a")
    org_b = _org(db_session, "org-ios-b")
    verified_a = _verify_domain(db_session, org_a, "acme.example")
    verified_b = _verify_domain(db_session, org_b, "beta.example")
    store = FakeArtifactStore()
    ipa_bytes = (IPA_FIXTURES / "ipa_vulnerable.ipa").read_bytes()

    upload = binaries.upload_binary(
        db_session,
        store,
        POLICY_ZERO,
        FakeQueue(db_session),
        org_id=org_a,
        filename="vulnerable.ipa",
        source=io.BytesIO(ipa_bytes),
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
                "format": "ipa",
                "slices": [
                    {
                        "index": 0,
                        "format": "macho",
                        "arch": "arm64",
                        "bitness": 64,
                        "endianness": "little",
                        "file_type": "executable",
                        "path": "Payload/VulnApp.app/VulnApp",
                        "soname": None,
                        "libraries": [],
                        "libraries_truncated": False,
                        "stripped": True,
                        "signed": False,
                        "hardening": {
                            "pie": False,
                            "signed": False,
                            "hardened_runtime": False,
                            "get_task_allow": False,
                            "crypt_id": 0,
                        },
                    },
                    {
                        "index": 1,
                        "format": "macho",
                        "arch": "arm64",
                        "bitness": 64,
                        "endianness": "little",
                        "file_type": "dylib",
                        "path": "Payload/VulnApp.app/Frameworks/OpenSSL.framework/OpenSSL",
                        "soname": None,
                        "libraries": [],
                        "libraries_truncated": False,
                        "stripped": True,
                        "signed": False,
                        "hardening": {
                            "pie": None,
                            "signed": False,
                            "hardened_runtime": False,
                            "get_task_allow": False,
                            "crypt_id": 0,
                        },
                    },
                ],
                "components": [
                    {
                        "name": "openssl",
                        "display_name": "OpenSSL",
                        "version": "1.0.2k",
                        "source": "framework_plist",
                        "evidence": "Frameworks/OpenSSL.framework/Info.plist",
                    },
                    {
                        "name": "acmekit",
                        "display_name": "AcmeKit",
                        "version": "2.4.0",
                        "source": "framework_plist",
                        "evidence": "Frameworks/AcmeKit.framework/Info.plist",
                    },
                ],
            }
        ).encode(),
    )
    secrets_res = SandboxResult(
        0,
        json.dumps(
            {
                "version": 1,
                "status": "ok",
                "format": "ipa",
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
        0, json.dumps({"version": 1, "status": "ok", "format": "ipa", "android": None}).encode()
    )
    android_sdks_res = SandboxResult(
        0,
        json.dumps({"version": 1, "status": "ok", "format": "ipa", "android_sdks": None}).encode(),
    )
    ios_res = SandboxResult(
        0,
        json.dumps(
            {
                "version": 1,
                "status": "ok",
                "format": "ipa",
                "ios": {
                    "app_bundle": "Payload/VulnApp.app",
                    "bundle_id": "com.acme.vulnapp",
                    "bundle_name": "VulnApp",
                    "display_name": "VulnApp",
                    "executable": "VulnApp",
                    "version": "10",
                    "short_version": "1.2.0",
                    "min_os_version": "13.0",
                    "platform_name": "iphoneos",
                    "sdk_name": "iphoneos17.0",
                    "device_families": ["iphone", "ipad"],
                    "usage_descriptions": ["NSCameraUsageDescription"],
                    "background_modes": [],
                    "file_sharing_enabled": False,
                    "ats": {
                        "present": True,
                        "allows_arbitrary_loads": True,
                        "allows_arbitrary_loads_in_web_content": False,
                        "allows_arbitrary_loads_for_media": False,
                        "allows_local_networking": False,
                        "has_fine_grained_override": False,
                        "exception_domains": [
                            {
                                "domain": "legacy.acme.example",
                                "includes_subdomains": True,
                                "allows_insecure_http": True,
                                "minimum_tls_version": "TLSv1.0",
                                "requires_forward_secrecy": True,
                            }
                        ],
                        "exception_domains_truncated": False,
                    },
                    "url_types": [
                        {
                            "name": "com.acme.vulnapp",
                            "role": "Editor",
                            "schemes": ["vulnapp", "acme-pay", "https"],
                        }
                    ],
                    "custom_url_schemes": ["acme-pay", "vulnapp"],
                    "url_schemes_truncated": False,
                    "queried_schemes": [],
                    "entitlements": {
                        "present": False,
                        "get_task_allow": False,
                        "explicit_get_task_allow": None,
                        "aps_environment": None,
                        "application_identifier": None,
                        "team_identifier": None,
                        "associated_domains": [],
                        "keychain_access_groups": [],
                        "application_groups": [],
                        "keys": [],
                    },
                    "mobileprovision": {
                        "name": "VulnApp Dev Profile",
                        "app_id_name": "Acme VulnApp",
                        "team_name": "Acme Test Team",
                        "team_identifiers": ["ABCDE12345"],
                        "uuid": "00000000-0000-4000-8000-000000000107",
                        "profile_type": "development",
                        "creation_date": "2026-01-01T00:00:00+00:00",
                        "expiration_date": "2027-01-01T00:00:00+00:00",
                        "provisions_all_devices": False,
                        "provisioned_devices_count": 1,
                        "get_task_allow": True,
                        "associated_domains": [
                            "applinks:app.acme.example",
                            "applinks:app.beta.example",
                        ],
                        "entitlement_keys": [
                            "application-identifier",
                            "com.apple.developer.associated-domains",
                            "get-task-allow",
                        ],
                        "developer_certificates": [],
                    },
                    "associated_domains": [
                        {
                            "raw": "applinks:app.acme.example",
                            "service": "applinks",
                            "host": "app.acme.example",
                            "port": None,
                            "wildcard": False,
                            "mode": None,
                        },
                        {
                            "raw": "applinks:app.beta.example",
                            "service": "applinks",
                            "host": "app.beta.example",
                            "port": None,
                            "wildcard": False,
                            "mode": None,
                        },
                    ],
                    "associated_domains_truncated": False,
                    "encryption": {"any_encrypted": False, "encrypted_binaries": []},
                    "frameworks": [
                        {
                            "name": "OpenSSL",
                            "bundle_id": "org.openssl.OpenSSL",
                            "short_version": "1.0.2k",
                            "version": "1.0.2k",
                            "path": "Payload/VulnApp.app/Frameworks/OpenSSL.framework/OpenSSL",
                            "signed": False,
                            "encrypted": False,
                        }
                    ],
                },
            }
        ).encode(),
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
    assert {
        ("binary.ios.ats_disabled", ""),
        ("binary.ios.ats_exceptions", ""),
        ("binary.ios.get_task_allow", ""),
        ("binary.ios.url_schemes", ""),
        ("binary.hardening.no_pie", "Payload/VulnApp.app/VulnApp"),
        ("binary.hardening.unsigned", "Payload/VulnApp.app/VulnApp"),
        ("binary.hardening.unsigned", "Payload/VulnApp.app/Frameworks/OpenSSL.framework/OpenSSL"),
        ("binary.components.known_vulnerable", "openssl"),
    } == set(by_key)
    assert by_key[("binary.ios.get_task_allow", "")].severity is Severity.HIGH
    assert by_key[("binary.components.known_vulnerable", "openssl")].confidence is Confidence.MEDIUM
    assert not any(
        f.rule_id in {"binary.hardening.no_hardened_runtime", "binary.hardening.get_task_allow"}
        for f in findings
    )

    discovered_a = db_session.scalars(
        select(Asset).where(Asset.org_id == org_a, Asset.parent_id == verified_a.id)
    ).all()
    assert {(a.type, a.value) for a in discovered_a} == {
        (AssetType.SUBDOMAIN, "api.acme.example"),
        (AssetType.URL, "https://api.acme.example/"),
        (AssetType.SUBDOMAIN, "app.acme.example"),
        (AssetType.URL, "https://app.acme.example/"),
    }
    discovered_b = db_session.scalars(
        select(Asset).where(Asset.org_id == org_b, Asset.parent_id == verified_b.id)
    ).all()
    assert discovered_b == []

    edges = db_session.scalars(
        select(AssetRelation).where(
            AssetRelation.org_id == org_a,
            AssetRelation.from_asset_id == upload.asset_id,
            AssetRelation.kind == RelationKind.REFERENCES,
        )
    ).all()
    assert len(edges) == 4

    bin_asset = db_session.get_one(Asset, upload.asset_id)
    assert bin_asset.details["ios"]["bundle_id"] == "com.acme.vulnapp"
    assert {c["name"] for c in bin_asset.details["components"]} == {"OpenSSL", "AcmeKit"}
    assert set(bin_asset.details["static_references"]["info_only"]) == {
        "https://app.beta.example",
        "https://secret.thirdparty.org",
    }

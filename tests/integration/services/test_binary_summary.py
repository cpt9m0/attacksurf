"""Integration tests for binary/app AI risk summary execution, version diff, and views (#110)."""

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import pytest
from pydantic import SecretStr
from sqlalchemy.orm import Session

from attacksurf.ai.binary_summary import (
    BINARY_SUMMARY_PROMPT_VERSION,
    MAX_BINARY_SUMMARY_ENDPOINTS,
    MAX_BINARY_SUMMARY_PRIVACY_SDKS,
)
from attacksurf.ai.schemas import (
    BinaryCapabilities,
    BinarySummary,
    FalsePositiveLikelihood,
    KeyRisk,
    StoredTriage,
    TriagePriority,
)
from attacksurf.ai.summary import SUMMARY_PURPOSE
from attacksurf.ai.triage import TRIAGE_BINARY_PROMPT_VERSION
from attacksurf.config import Settings
from attacksurf.domain.artifacts import ArtifactKind
from attacksurf.domain.assets import AssetSource, AssetType, RelationKind
from attacksurf.domain.findings import Confidence, EvidenceKind, Severity
from attacksurf.domain.llm import (
    KeySource,
    LLMConfig,
    LLMError,
    LLMUnavailable,
    ProviderKind,
)
from attacksurf.domain.scans import JobStatus, ScanStatus, ScanTrigger
from attacksurf.infra.db.models import (
    Artifact,
    Asset,
    AuditLog,
    Evidence,
    Finding,
    FindingObservation,
    Job,
    LLMUsage,
    Scan,
)
from attacksurf.infra.db.tenancy import scoped
from attacksurf.services import binary_summary, notifications, summary, summary_views, triage
from attacksurf.services.assets import record_asset, record_relation
from tests.fakes import FakeLLMProvider
from tests.helpers import make_settings
from tests.integration.factories import make_finding, make_org

MODEL = "claude-sonnet-4-5"
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
_CONFIG = LLMConfig(
    provider=ProviderKind.ANTHROPIC,
    model=MODEL,
    api_key=SecretStr("instance-key"),
    source=KeySource.INSTANCE,
)


def _settings(budget: int = 500_000) -> Settings:
    return make_settings(
        env="test",
        secret_key=SecretStr("test-secret-key"),
        llm_api_key=SecretStr("instance-key"),
        llm_model=MODEL,
        llm_monthly_instance_token_budget=budget,
    )


def _add_artifact(session: Session, org_id: UUID, asset: Asset, *, size_bytes: int = 1024) -> None:
    session.add(
        Artifact(
            org_id=org_id,
            asset_id=asset.id,
            kind=ArtifactKind.BINARY.value,
            storage_key=f"{org_id}/{asset.id}",
            sha256=asset.value.removeprefix("sha256:"),
            size_bytes=size_bytes,
            key_envelope=b"\x00" * 61,
            delete_after=NOW + timedelta(days=1),
        )
    )
    session.flush()


def _binary_scan(
    session: Session,
    org_id: UUID,
    *,
    digest_char: str,
    details: dict[str, Any],
    created_at: datetime | None = None,
    status: ScanStatus = ScanStatus.COMPLETED,
) -> tuple[Asset, Scan]:
    asset = record_asset(
        session,
        org_id,
        AssetType.BINARY,
        f"sha256:{digest_char * 64}",
        source=AssetSource.USER,
    )
    asset.details = details
    if created_at is not None:
        asset.created_at = created_at
    _add_artifact(session, org_id, asset, size_bytes=2048)
    ts = created_at or NOW
    scan = Scan(
        org_id=org_id,
        root_asset_id=asset.id,
        profile="binary_static",
        status=status,
        triggered_by=ScanTrigger.USER,
        stats={"revision": digest_char * 64},
        started_at=ts,
        finished_at=ts + timedelta(minutes=2),
        created_at=ts,
    )
    session.add(scan)
    session.flush()
    return asset, scan


def _observed(session: Session, scan: Scan, asset_id: UUID, **fields: Any) -> Finding:
    finding = make_finding(session, scan.org_id, asset_id, **fields)
    session.add(
        FindingObservation(
            org_id=scan.org_id,
            scan_id=scan.id,
            finding_id=finding.id,
            severity=finding.severity,
            suppressed=False,
        )
    )
    session.flush()
    return finding


def _job(session: Session, scan: Scan) -> Job:
    job = Job(
        org_id=scan.org_id,
        scan_id=scan.id,
        stage="summary",
        status=JobStatus.QUEUED,
    )
    session.add(job)
    session.commit()
    return job


def _apk_details(
    *,
    package: str = "com.acme.payments",
    version_name: str = "2.0.0",
    version_code: str = "200",
    permissions: list[str] | None = None,
    dangerous_permissions: list[str] | None = None,
    exported: list[dict[str, Any]] | None = None,
    sdks: list[dict[str, Any]] | None = None,
    static_refs: list[str] | None = None,
    previous_asset_id: str | None = None,
    cert_subject: str = "CN=Private Dev,O=Secret Corp",
) -> dict[str, Any]:
    upload: dict[str, Any] = {"filename": f"acme-{version_name}.apk", "format_hint": "zip"}
    if previous_asset_id is not None:
        upload["previous_asset_id"] = previous_asset_id
    return {
        "upload": upload,
        "binary": {
            "format": "apk",
            "slices": [
                {
                    "format": "elf",
                    "abi": "arm64-v8a",
                    "arch": "aarch64",
                    "bitness": 64,
                    "file_type": "shared_library",
                    "stripped": True,
                    "signed": False,
                    "libraries": ["libssl.so.3", "libcrypto.so.3", "libdbus.so"],
                    "hardening": {"nx": False, "relro": "partial"},
                }
            ],
        },
        "components": [{"name": "OpenSSL", "version": "1.1.1", "source": "banner"}],
        "android": {
            "package": package,
            "version_name": version_name,
            "version_code": version_code,
            "min_sdk": 24,
            "target_sdk": 34,
            "effective_target_sdk": 34,
            "debuggable": False,
            "allow_backup": False,
            "uses_cleartext_traffic": True,
            "permissions": permissions or ["android.permission.INTERNET"],
            "dangerous_permissions": dangerous_permissions or [],
            "exported_components": exported or [],
            "deep_links": [{"component": "MainActivity", "scheme": "acme", "host": "pay"}],
            "signing": {
                "signed": True,
                "schemes": ["v2"],
                "certificates": [
                    {
                        "sha256": "c" * 64,
                        "subject": cert_subject,
                        "issuer": cert_subject,
                        "is_debug": False,
                        "self_signed": False,
                    }
                ],
            },
        },
        "android_sdks": {
            "summary": {"tracker_categories": ["analytics"]},
            "build_metadata": {"agp_version": "8.4.0", "kotlin_version": "2.0.0"},
            "sdks": sdks
            or [
                {
                    "name": "OkHttp",
                    "package": "com.squareup.okhttp3:okhttp",
                    "versions": ["4.12.0"],
                    "category": "networking",
                    "is_tracker": False,
                    "vulnerable": False,
                },
                {
                    "name": "Firebase Analytics",
                    "package": "com.google.firebase:firebase-analytics",
                    "versions": ["21.5.0"],
                    "category": "analytics",
                    "is_tracker": True,
                    "vulnerable": False,
                },
            ],
        },
        "static_references": {"info_only": static_refs or ["https://api.acme.example/v1"]},
    }


def _reply(refs: list[str], *, headline: str = "Binary summary headline.") -> BinarySummary:
    return BinarySummary(
        headline=headline,
        overview="Android APK built with Kotlin and OkHttp.",
        capabilities=BinaryCapabilities(
            network="Uses libssl and OkHttp with cleartext permitted.",
            crypto="Bundles OpenSSL / libcrypto.",
            ipc="Exports unprotected components.",
            permissions="Requests CAMERA and INTERNET.",
        ),
        privacy_sdks="Embeds Firebase Analytics.",
        top_risks=[KeyRisk(finding_ref=ref, why=f"Risk {ref}") for ref in refs],
        changes="Changes summarized.",
        next_actions=["Fix top risks."],
    )


def test_run_summary_generates_binary_summary_records_redactions_and_feeds_notifications(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = make_org(db_session, "bin-apk-org")
    other_org = make_org(db_session, "bin-other-org")
    token = "ghp_" + secrets.token_hex(18)
    asset, scan = _binary_scan(db_session, org.id, digest_char="a", details=_apk_details())
    f1 = _observed(
        db_session,
        scan,
        asset.id,
        rule_id="binary.android.cleartext_traffic",
        title=f"Cleartext endpoint with Bearer {token}",
        severity=Severity.HIGH,
        location="AndroidManifest.xml",
    )
    job = _job(db_session, scan)
    provider = FakeLLMProvider(
        _reply(["F1", "F99"], headline="Cleartext APK risk").model_dump_json()
    )
    monkeypatch.setattr(summary, "build_provider", lambda _cfg: provider)

    summary.run_summary(
        db_session,
        org.id,
        job.id,
        _settings(),
        retry_allowed=False,
        now=NOW,
    )

    db_session.refresh(scan)
    db_session.refresh(asset)
    assert scan.status is ScanStatus.COMPLETED
    assert summary.NOTABLE_TAG not in (asset.tags or ())

    stored = summary.stored_binary_summary(scan)
    assert stored is not None
    assert stored.kind == "binary"
    assert stored.prompt_version == BINARY_SUMMARY_PROMPT_VERSION
    assert [r.finding_id for r in stored.top_risks] == [f1.id]
    assert summary.stored_summary(scan) is None
    assert summary.stored_repo_summary(scan) is None
    assert notifications._summary_headline(scan) == "Cleartext APK risk"

    # Redelivery is idempotent and does not call the LLM a second time.
    summary.run_summary(
        db_session,
        org.id,
        job.id,
        _settings(),
        retry_allowed=False,
        now=NOW,
    )
    assert len(provider.calls) == 1

    sent = "\n".join(msg.content for msg in provider.calls[0].messages)
    assert token not in sent
    assert "Private Dev" not in sent
    assert "Secret Corp" not in sent

    [usage] = db_session.scalars(
        scoped(LLMUsage, org.id).where(LLMUsage.purpose == SUMMARY_PURPOSE)
    ).all()
    assert usage.redaction_count is not None
    assert usage.redaction_count >= 1
    assert (
        db_session.scalars(
            scoped(AuditLog, org.id).where(AuditLog.action == triage.CODE_SNIPPETS_SENT)
        ).all()
        == []
    )

    latest_id, view = summary_views.get_latest_binary_summary(db_session, org.id, asset.id)
    assert latest_id == scan.id
    assert view is not None
    assert view.is_binary is True
    assert view.binary_summary is not None
    assert summary_views.get_latest_binary_summary(db_session, other_org.id, asset.id) == (
        None,
        None,
    )


def test_build_binary_summary_input_keeps_current_triage_v4_and_ignores_stale(
    db_session: Session,
) -> None:
    org = make_org(db_session, "bin-triage-org")
    asset, scan = _binary_scan(db_session, org.id, digest_char="b", details=_apk_details())
    current_f = _observed(
        db_session,
        scan,
        asset.id,
        rule_id="binary.android.cleartext_traffic",
        title="Cleartext traffic allowed",
        severity=Severity.MEDIUM,
        location="AndroidManifest.xml",
    )
    stale_f = _observed(
        db_session,
        scan,
        asset.id,
        rule_id="binary.hardening.no_nx",
        title="Native library lacks NX",
        severity=Severity.HIGH,
        location="lib/arm64-v8a/liba.so",
    )

    digest = triage.binary_context_digests(db_session, org.id, [asset.id])[asset.id]
    current_key = triage.triage_cache_key(
        TRIAGE_BINARY_PROMPT_VERSION,
        MODEL,
        triage._cache_input(current_f, context_digest=digest),
    )
    current_f.ai_triage = StoredTriage(
        adjusted_severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        false_positive_likelihood=FalsePositiveLikelihood.LOW,
        priority=TriagePriority.P1,
        rationale="Active v4 verdict must be kept.",
        exploitability="MITM on public Wi-Fi.",
        remediation_steps=["Disable cleartext traffic."],
        prompt_version=TRIAGE_BINARY_PROMPT_VERSION,
        provider=ProviderKind.ANTHROPIC,
        model=MODEL,
        cache_key=current_key,
        triaged_at=NOW,
    ).model_dump(mode="json")
    stale_f.ai_triage = StoredTriage(
        adjusted_severity=Severity.LOW,
        confidence=Confidence.LOW,
        false_positive_likelihood=FalsePositiveLikelihood.HIGH,
        priority=TriagePriority.P4,
        rationale="Stale verdict must be ignored.",
        exploitability="",
        remediation_steps=[],
        prompt_version=TRIAGE_BINARY_PROMPT_VERSION,
        provider=ProviderKind.ANTHROPIC,
        model=MODEL,
        cache_key="0" * 64,
        triaged_at=NOW,
    ).model_dump(mode="json")
    db_session.flush()

    inp = binary_summary.build_binary_summary_input(db_session, org.id, scan.id)
    assert inp.findings[0].finding_id == current_f.id
    assert inp.findings[0].triage is not None
    assert inp.findings[0].triage.rationale == "Active v4 verdict must be kept."
    stale_entry = next(f for f in inp.findings if f.finding_id == stale_f.id)
    assert stale_entry.triage is None


def test_version_diff_explicit_previous_asset_id_and_tenant_isolation(
    db_session: Session,
) -> None:
    org = make_org(db_session, "bin-diff-org")
    other_org = make_org(db_session, "bin-diff-other")

    v1_asset, v1_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="1",
        created_at=NOW - timedelta(days=2),
        details=_apk_details(
            version_name="1.0.0",
            version_code="100",
            permissions=["android.permission.INTERNET", "android.permission.READ_CONTACTS"],
            dangerous_permissions=["android.permission.READ_CONTACTS"],
            exported=[
                {
                    "kind": "activity",
                    "name": "OldActivity",
                    "protected": False,
                    "is_launcher": False,
                }
            ],
            sdks=[
                {
                    "name": "OkHttp",
                    "package": "com.squareup.okhttp3:okhttp",
                    "versions": ["4.10.0"],
                    "category": "networking",
                    "is_tracker": False,
                    "vulnerable": False,
                },
                {
                    "name": "OldTracker",
                    "package": "com.old:tracker",
                    "versions": ["1.0.0"],
                    "category": "analytics",
                    "is_tracker": True,
                    "vulnerable": False,
                },
            ],
            static_refs=["https://old.acme.example"],
        ),
    )
    old_ep = record_asset(
        db_session, org.id, AssetType.SUBDOMAIN, "old-api.acme.example", source=AssetSource.USER
    )
    record_relation(db_session, org.id, v1_asset.id, old_ep.id, RelationKind.REFERENCES)
    _observed(
        db_session,
        v1_scan,
        v1_asset.id,
        rule_id="binary.android.old_min_sdk",
        title="Old minSdk",
        severity=Severity.MEDIUM,
        location="AndroidManifest.xml",
    )

    # Foreign org binary sharing package ID must never be selected.
    foreign_asset, _ = _binary_scan(
        db_session,
        other_org.id,
        digest_char="9",
        created_at=NOW - timedelta(days=1),
        details=_apk_details(version_name="9.9.9", version_code="999"),
    )

    v2_asset, v2_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="2",
        created_at=NOW,
        details=_apk_details(
            version_name="2.0.0",
            version_code="200",
            previous_asset_id=str(v1_asset.id),
            permissions=["android.permission.INTERNET", "android.permission.CAMERA"],
            dangerous_permissions=["android.permission.CAMERA"],
            exported=[
                {
                    "kind": "activity",
                    "name": "NewDeepLinkActivity",
                    "protected": False,
                    "is_launcher": False,
                }
            ],
            sdks=[
                {
                    "name": "OkHttp",
                    "package": "com.squareup.okhttp3:okhttp",
                    "versions": ["4.12.0"],
                    "category": "networking",
                    "is_tracker": False,
                    "vulnerable": False,
                },
                {
                    "name": "Firebase Analytics",
                    "package": "com.google.firebase:firebase-analytics",
                    "versions": ["21.5.0"],
                    "category": "analytics",
                    "is_tracker": True,
                    "vulnerable": False,
                },
            ],
            static_refs=["https://new.acme.example"],
        ),
    )
    new_ep = record_asset(
        db_session, org.id, AssetType.SUBDOMAIN, "new-api.acme.example", source=AssetSource.USER
    )
    record_relation(db_session, org.id, v2_asset.id, new_ep.id, RelationKind.REFERENCES)
    _observed(
        db_session,
        v2_scan,
        v2_asset.id,
        rule_id="binary.android.cleartext_traffic",
        title="Cleartext allowed",
        severity=Severity.HIGH,
        location="AndroidManifest.xml",
    )

    inp = binary_summary.build_binary_summary_input(db_session, org.id, v2_scan.id)
    diff = inp.version_diff
    assert diff is not None
    assert diff.previous_version == "1.0.0 (100)"
    assert diff.added_permissions == ("android.permission.CAMERA",)
    assert diff.removed_permissions == ("android.permission.READ_CONTACTS",)
    assert diff.added_dangerous_permissions == ("android.permission.CAMERA",)
    assert diff.removed_dangerous_permissions == ("android.permission.READ_CONTACTS",)
    assert diff.added_endpoints == ("https://new.acme.example", "new-api.acme.example")
    assert diff.removed_endpoints == ("https://old.acme.example", "old-api.acme.example")
    assert diff.updated_components == ("com.squareup.okhttp3:okhttp: 4.10.0 -> 4.12.0",)
    assert diff.added_exported_components == ("activity:NewDeepLinkActivity",)
    assert diff.removed_exported_components == ("activity:OldActivity",)
    assert diff.added_privacy_sdks == ("Firebase Analytics",)
    assert diff.removed_privacy_sdks == ("OldTracker",)
    assert diff.previous_open_findings == 1
    assert diff.current_open_findings == 1
    assert diff.new_finding_rules == ("binary.android.cleartext_traffic",)
    assert diff.resolved_finding_rules == ("binary.android.old_min_sdk",)

    # Explicit pointer to a foreign org asset is ignored.
    v3_asset, v3_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="3",
        created_at=NOW + timedelta(days=1),
        details=_apk_details(
            package="com.acme.isolated",
            previous_asset_id=str(foreign_asset.id),
        ),
    )
    assert (
        binary_summary.build_binary_summary_input(db_session, org.id, v3_scan.id).version_diff
        is None
    )
    assert v3_asset.id != foreign_asset.id


def test_version_diff_implicit_ios_bundle_no_forward_diff_and_native_none(
    db_session: Session,
) -> None:
    org = make_org(db_session, "bin-ios-org")
    v1_details = {
        "upload": {"filename": "app-1.ipa", "format_hint": "zip"},
        "binary": {"format": "ipa", "slices": []},
        "ios": {
            "bundle_id": "com.acme.iosapp",
            "short_version": "1.0",
            "version": "10",
            "usage_descriptions": ["NSCameraUsageDescription"],
            "custom_url_schemes": ["acme"],
            "frameworks": [
                {"name": "FirebaseAnalytics", "short_version": "10.0.0", "path": "Frameworks/FA"}
            ],
            "ats": {"allows_arbitrary_loads": False, "exception_domains": []},
            "entitlements": {"get_task_allow": False, "keys": []},
            "encryption": {"any_encrypted": False},
        },
    }
    v2_details = {
        "upload": {"filename": "app-2.ipa", "format_hint": "zip"},
        "binary": {"format": "ipa", "slices": []},
        "ios": {
            "bundle_id": "com.acme.iosapp",
            "short_version": "2.0",
            "version": "20",
            "usage_descriptions": [
                "NSCameraUsageDescription",
                "NSLocationWhenInUseUsageDescription",
            ],
            "custom_url_schemes": ["acme", "acme-pay"],
            "frameworks": [
                {"name": "FirebaseAnalytics", "short_version": "10.2.0", "path": "Frameworks/FA"},
                {"name": "AppsFlyerLib", "short_version": "6.12.0", "path": "Frameworks/AF"},
            ],
            "ats": {"allows_arbitrary_loads": True, "exception_domains": []},
            "entitlements": {"get_task_allow": False, "keys": ["aps-environment"]},
            "encryption": {"any_encrypted": True},
        },
    }
    _, v1_scan = _binary_scan(
        db_session, org.id, digest_char="4", created_at=NOW - timedelta(days=1), details=v1_details
    )
    _, v2_scan = _binary_scan(
        db_session, org.id, digest_char="5", created_at=NOW, details=v2_details
    )

    v2_input = binary_summary.build_binary_summary_input(db_session, org.id, v2_scan.id)
    assert v2_input.version_diff is not None
    assert v2_input.version_diff.previous_version == "1.0 (10)"
    assert v2_input.version_diff.added_permissions == (
        "NSLocationWhenInUseUsageDescription",
        "entitlement:aps-environment",
    )
    assert v2_input.version_diff.added_exported_components == ("acme-pay",)
    assert v2_input.version_diff.added_privacy_sdks == ("AppsFlyerLib",)

    # Rescanning v1 must NOT diff forward against v2.
    assert (
        binary_summary.build_binary_summary_input(db_session, org.id, v1_scan.id).version_diff
        is None
    )

    # Native ELF without explicit previous_asset_id has version_diff=None.
    _, elf_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="6",
        details={
            "upload": {"filename": "svc", "format_hint": "elf"},
            "binary": {
                "format": "elf",
                "slices": [
                    {
                        "format": "elf",
                        "arch": "x86_64",
                        "bitness": 64,
                        "file_type": "executable",
                        "stripped": True,
                        "signed": False,
                        "libraries": ["libssl.so.3"],
                        "hardening": {"pie": False, "nx": True},
                    }
                ],
            },
        },
    )
    elf_input = binary_summary.build_binary_summary_input(db_session, org.id, elf_scan.id)
    assert elf_input.facts.platform == "linux"
    assert elf_input.version_diff is None


def test_run_summary_binary_retry_and_terminal_error_handling(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = make_org(db_session, "bin-err-org")
    asset, scan = _binary_scan(db_session, org.id, digest_char="7", details=_apk_details())
    job = _job(db_session, scan)
    monkeypatch.setattr(
        summary,
        "send_prepared_binary_summary",
        lambda *_a, **_kw: (_ for _ in ()).throw(LLMUnavailable("down")),
    )
    with pytest.raises(LLMUnavailable):
        summary.run_summary(db_session, org.id, job.id, _settings(), retry_allowed=True, now=NOW)

    monkeypatch.setattr(
        summary,
        "send_prepared_binary_summary",
        lambda *_a, **_kw: (_ for _ in ()).throw(LLMError("invalid output")),
    )
    summary.run_summary(db_session, org.id, job.id, _settings(), retry_allowed=False, now=NOW)
    db_session.refresh(job)
    db_session.refresh(scan)
    assert job.status is JobStatus.FAILED
    assert scan.status is ScanStatus.COMPLETED
    assert scan.ai_summary is None
    assert asset.id == scan.root_asset_id


def test_stored_binary_summary_handles_invalid_rows(db_session: Session) -> None:
    org = make_org(db_session, "bin-invalid-org")
    _, scan = _binary_scan(db_session, org.id, digest_char="8", details=_apk_details())
    scan.ai_summary = {"kind": "binary", "broken": True}
    assert summary.stored_binary_summary(scan) is None
    assert summary.stored_any_summary(scan) is None


def test_hardening_summary_excludes_macos_only_mitigations_for_ipa(db_session: Session) -> None:
    org = make_org(db_session, "bin-ipa-hardening-org")
    _, healthy_ipa_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="a",
        details={
            "upload": {"filename": "healthy.ipa", "format_hint": "zip"},
            "binary": {
                "format": "ipa",
                "slices": [
                    {
                        "format": "macho",
                        "arch": "arm64",
                        "bitness": 64,
                        "file_type": "executable",
                        "stripped": True,
                        "signed": True,
                        "hardening": {
                            "pie": True,
                            "signed": True,
                            "hardened_runtime": False,
                            "get_task_allow": True,
                        },
                    }
                ],
            },
            "ios": {"bundle_id": "com.acme.healthy", "short_version": "1.0"},
        },
    )
    _, weak_ipa_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="b",
        details={
            "upload": {"filename": "weak.ipa", "format_hint": "zip"},
            "binary": {
                "format": "ipa",
                "slices": [
                    {
                        "format": "macho",
                        "arch": "arm64",
                        "bitness": 64,
                        "file_type": "executable",
                        "stripped": True,
                        "signed": False,
                        "hardening": {
                            "pie": False,
                            "signed": False,
                            "hardened_runtime": False,
                            "get_task_allow": True,
                        },
                    }
                ],
            },
            "ios": {"bundle_id": "com.acme.weak", "short_version": "1.0"},
        },
    )
    _, macos_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="c",
        details={
            "upload": {"filename": "tool", "format_hint": "macho"},
            "binary": {
                "format": "macho",
                "slices": [
                    {
                        "format": "macho",
                        "arch": "arm64",
                        "bitness": 64,
                        "file_type": "executable",
                        "stripped": False,
                        "signed": True,
                        "hardening": {
                            "pie": True,
                            "signed": True,
                            "hardened_runtime": False,
                            "get_task_allow": True,
                        },
                    }
                ],
            },
        },
    )

    healthy_inp = binary_summary.build_binary_summary_input(db_session, org.id, healthy_ipa_scan.id)
    assert healthy_inp.facts.hardening_summary["missing_mitigations"] == []

    weak_inp = binary_summary.build_binary_summary_input(db_session, org.id, weak_ipa_scan.id)
    assert weak_inp.facts.hardening_summary["missing_mitigations"] == ["pie", "signed"]

    macos_inp = binary_summary.build_binary_summary_input(db_session, org.id, macos_scan.id)
    assert macos_inp.facts.hardening_summary["missing_mitigations"] == [
        "hardened_runtime",
        "get_task_allow",
    ]


def test_version_diff_compares_complete_linked_endpoint_sets_beyond_prompt_cap(
    db_session: Session,
) -> None:
    org = make_org(db_session, "bin-ep-diff-org")
    v1_asset, _ = _binary_scan(
        db_session,
        org.id,
        digest_char="d",
        created_at=NOW - timedelta(days=1),
        details=_apk_details(version_name="1.0.0", version_code="100", static_refs=[]),
    )
    v2_asset, v2_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="e",
        created_at=NOW,
        details=_apk_details(
            version_name="2.0.0",
            version_code="200",
            previous_asset_id=str(v1_asset.id),
            static_refs=[],
        ),
    )
    for idx in range(1, MAX_BINARY_SUMMARY_ENDPOINTS + 1):
        ep = record_asset(
            db_session,
            org.id,
            AssetType.SUBDOMAIN,
            f"ep-{idx:02d}.acme.example",
            source=AssetSource.USER,
        )
        record_relation(db_session, org.id, v1_asset.id, ep.id, RelationKind.REFERENCES)
        record_relation(db_session, org.id, v2_asset.id, ep.id, RelationKind.REFERENCES)
    for new_name in ("ep-00.acme.example", "ep-31.acme.example"):
        new_ep = record_asset(
            db_session,
            org.id,
            AssetType.SUBDOMAIN,
            new_name,
            source=AssetSource.USER,
        )
        record_relation(db_session, org.id, v2_asset.id, new_ep.id, RelationKind.REFERENCES)

    inp = binary_summary.build_binary_summary_input(db_session, org.id, v2_scan.id)
    assert inp.version_diff is not None
    assert inp.version_diff.added_endpoints == ("ep-00.acme.example", "ep-31.acme.example")
    assert inp.version_diff.removed_endpoints == ()
    assert len(inp.facts.capabilities.linked_assets) == MAX_BINARY_SUMMARY_ENDPOINTS


def test_version_diff_includes_ios_background_modes_and_notable_entitlements(
    db_session: Session,
) -> None:
    org = make_org(db_session, "bin-ios-perm-diff-org")
    v1_details = {
        "upload": {"filename": "app-1.ipa", "format_hint": "zip"},
        "binary": {"format": "ipa", "slices": []},
        "ios": {
            "bundle_id": "com.acme.perms",
            "short_version": "1.0",
            "usage_descriptions": ["NSCameraUsageDescription"],
            "background_modes": ["audio"],
            "entitlements": {"keys": ["keychain-access-groups"]},
        },
    }
    v2_details = {
        "upload": {"filename": "app-2.ipa", "format_hint": "zip"},
        "binary": {"format": "ipa", "slices": []},
        "ios": {
            "bundle_id": "com.acme.perms",
            "short_version": "2.0",
            "usage_descriptions": ["NSCameraUsageDescription"],
            "background_modes": ["location"],
            "entitlements": {
                "keys": [
                    "com.apple.security.application-groups",
                    "com.apple.developer.unrelated",
                ]
            },
        },
    }
    _, _ = _binary_scan(
        db_session,
        org.id,
        digest_char="f",
        created_at=NOW - timedelta(days=1),
        details=v1_details,
    )
    _, v2_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="0",
        created_at=NOW,
        details=v2_details,
    )

    inp = binary_summary.build_binary_summary_input(db_session, org.id, v2_scan.id)
    assert inp.version_diff is not None
    assert inp.version_diff.added_permissions == (
        "background:location",
        "entitlement:com.apple.security.application-groups",
    )
    assert inp.version_diff.removed_permissions == (
        "background:audio",
        "entitlement:keychain-access-groups",
    )


def test_hardening_summary_preserves_elf_relocatable_and_pe32_exclusions(
    db_session: Session,
) -> None:
    org = make_org(db_session, "bin-reloc-pe32-org")
    _, reloc_rpath_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="a",
        details={
            "upload": {"filename": "mod.o", "format_hint": "elf"},
            "binary": {
                "format": "elf",
                "slices": [
                    {
                        "format": "elf",
                        "arch": "x86_64",
                        "bitness": 64,
                        "file_type": "relocatable",
                        "stripped": False,
                        "signed": False,
                        "hardening": {
                            "pie": False,
                            "nx": False,
                            "stack_canary": False,
                            "fortify": False,
                            "relro": "none",
                            "unsafe_rpath": ["$ORIGIN/../lib"],
                        },
                    }
                ],
            },
        },
    )
    _, reloc_clean_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="b",
        details={
            "upload": {"filename": "clean.o", "format_hint": "elf"},
            "binary": {
                "format": "elf",
                "slices": [
                    {
                        "format": "elf",
                        "arch": "x86_64",
                        "bitness": 64,
                        "file_type": "relocatable",
                        "stripped": False,
                        "signed": False,
                        "hardening": {
                            "pie": False,
                            "nx": False,
                            "stack_canary": False,
                            "fortify": False,
                            "relro": "none",
                        },
                    }
                ],
            },
        },
    )
    _, pe32_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="c",
        details={
            "upload": {"filename": "app32.exe", "format_hint": "pe"},
            "binary": {
                "format": "pe",
                "slices": [
                    {
                        "format": "pe",
                        "arch": "x86",
                        "bitness": 32,
                        "file_type": "executable",
                        "stripped": False,
                        "signed": True,
                        "hardening": {
                            "dynamic_base": True,
                            "high_entropy_va": False,
                            "nx_compat": True,
                            "cfg": True,
                            "signed": True,
                        },
                    }
                ],
            },
        },
    )
    _, pe64_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="d",
        details={
            "upload": {"filename": "app64.exe", "format_hint": "pe"},
            "binary": {
                "format": "pe",
                "slices": [
                    {
                        "format": "pe",
                        "arch": "x86_64",
                        "bitness": 64,
                        "file_type": "executable",
                        "stripped": False,
                        "signed": True,
                        "hardening": {
                            "dynamic_base": True,
                            "high_entropy_va": False,
                            "nx_compat": True,
                            "cfg": True,
                            "signed": True,
                        },
                    }
                ],
            },
        },
    )

    reloc_rpath_inp = binary_summary.build_binary_summary_input(
        db_session, org.id, reloc_rpath_scan.id
    )
    assert reloc_rpath_inp.facts.hardening_summary["missing_mitigations"] == ["unsafe_rpath"]

    reloc_clean_inp = binary_summary.build_binary_summary_input(
        db_session, org.id, reloc_clean_scan.id
    )
    assert reloc_clean_inp.facts.hardening_summary["missing_mitigations"] == []

    pe32_inp = binary_summary.build_binary_summary_input(db_session, org.id, pe32_scan.id)
    assert pe32_inp.facts.hardening_summary["missing_mitigations"] == []

    pe64_inp = binary_summary.build_binary_summary_input(db_session, org.id, pe64_scan.id)
    assert pe64_inp.facts.hardening_summary["missing_mitigations"] == ["high_entropy_va"]


def test_version_diff_compares_complete_privacy_sdk_inventories_beyond_prompt_cap(
    db_session: Session,
) -> None:
    org = make_org(db_session, "bin-sdk-cap-org")

    def _tracker(index: int) -> dict[str, Any]:
        return {
            "name": f"Tracker-{index:02d}",
            "package": f"com.tracker:t{index:02d}",
            "versions": ["1.0.0"],
            "category": "analytics",
            "is_tracker": True,
            "vulnerable": False,
        }

    base_trackers = [_tracker(i) for i in range(1, MAX_BINARY_SUMMARY_PRIVACY_SDKS + 1)]
    v1_asset, _ = _binary_scan(
        db_session,
        org.id,
        digest_char="e",
        created_at=NOW - timedelta(days=1),
        details=_apk_details(version_name="1.0.0", version_code="100", sdks=base_trackers),
    )
    _, v2_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="f",
        created_at=NOW,
        details=_apk_details(
            version_name="2.0.0",
            version_code="200",
            previous_asset_id=str(v1_asset.id),
            sdks=[_tracker(0), *base_trackers, _tracker(31)],
        ),
    )

    inp = binary_summary.build_binary_summary_input(db_session, org.id, v2_scan.id)
    assert inp.version_diff is not None
    assert inp.version_diff.added_privacy_sdks == ("Tracker-00", "Tracker-31")
    assert inp.version_diff.removed_privacy_sdks == ()
    assert len(inp.facts.privacy_sdks) == MAX_BINARY_SUMMARY_PRIVACY_SDKS


def test_dex_only_apk_populates_android_sdk_network_and_crypto_capabilities(
    db_session: Session,
) -> None:
    org = make_org(db_session, "bin-dex-caps-org")
    _, scan = _binary_scan(
        db_session,
        org.id,
        digest_char="1",
        details={
            "upload": {"filename": "dex-only.apk", "format_hint": "zip"},
            "binary": {"format": "apk", "slices": []},
            "components": [],
            "android": {"package": "com.acme.dexonly", "version_name": "1.0.0"},
            "android_sdks": {
                "sdks": [
                    {
                        "name": "OkHttp",
                        "package": "com.squareup.okhttp3:okhttp",
                        "category": "networking",
                        "is_tracker": False,
                    },
                    {
                        "name": "BouncyCastle",
                        "package": "org.bouncycastle:bcprov-jdk15on",
                        "category": "crypto",
                        "is_tracker": False,
                    },
                    {
                        "name": "Conscrypt",
                        "package": "org.conscrypt:conscrypt-android",
                        "category": "crypto",
                        "is_tracker": False,
                    },
                    {
                        "name": "Firebase Analytics",
                        "package": "com.google.firebase:firebase-analytics",
                        "category": "analytics",
                        "is_tracker": True,
                    },
                ]
            },
        },
    )

    inp = binary_summary.build_binary_summary_input(db_session, org.id, scan.id)
    assert inp.facts.capabilities.network_libraries == ("OkHttp",)
    assert inp.facts.capabilities.crypto_libraries == ("BouncyCastle", "Conscrypt")


def test_extract_components_matches_vulnerable_identities_and_versions(
    db_session: Session,
) -> None:
    org = make_org(db_session, "bin-vuln-comp-org")
    asset, scan = _binary_scan(
        db_session,
        org.id,
        digest_char="a",
        details={
            "upload": {"filename": "svc", "format_hint": "elf"},
            "binary": {"format": "elf", "slices": []},
            "components": [
                {"name": "OpenSSL", "version": "1.0.2k", "source": "embedded_string"},
                {"name": "OpenSSL", "version": "3.0.14", "source": "embedded_string"},
                {"name": "OpenSSL", "version": None, "source": "soname"},
                {"name": "libcurl", "version": "7.68.0", "source": "soname"},
                {"name": "GNU C Library", "version": "2.27", "source": "soname"},
                {"name": "zlib", "version": "1.3.1", "source": "soname"},
            ],
        },
    )
    openssl_f = _observed(
        db_session,
        scan,
        asset.id,
        rule_id="binary.components.known_vulnerable",
        title="Known vulnerable native component",
        severity=Severity.HIGH,
        location="openssl",
    )
    db_session.add(
        Evidence(
            org_id=org.id,
            finding_id=openssl_f.id,
            kind=EvidenceKind.RAW,
            data={"product": "OpenSSL", "versions": ["1.0.2k"]},
            captured_at=NOW,
        )
    )
    _observed(
        db_session,
        scan,
        asset.id,
        rule_id="binary.components.known_vulnerable",
        title="Known vulnerable native component",
        severity=Severity.MEDIUM,
        location="curl",
    )
    _observed(
        db_session,
        scan,
        asset.id,
        rule_id="binary.components.known_vulnerable",
        title="Known vulnerable native component",
        severity=Severity.HIGH,
        location="glibc",
    )
    db_session.flush()

    inp = binary_summary.build_binary_summary_input(db_session, org.id, scan.id)
    by_pair = {(c.name, c.version): c.vulnerable for c in inp.facts.components}
    assert by_pair == {
        ("OpenSSL", "1.0.2k"): True,
        ("OpenSSL", "3.0.14"): False,
        ("OpenSSL", None): False,
        ("libcurl", "7.68.0"): True,
        ("GNU C Library", "2.27"): True,
        ("zlib", "1.3.1"): False,
    }


def test_version_diff_preserves_multiple_native_component_versions(
    db_session: Session,
) -> None:
    org = make_org(db_session, "bin-multiver-org")
    v1_asset, _ = _binary_scan(
        db_session,
        org.id,
        digest_char="1",
        created_at=NOW - timedelta(days=2),
        details={
            "upload": {"filename": "svc-v1", "format_hint": "elf"},
            "binary": {"format": "elf", "slices": []},
            "components": [
                {"name": "OpenSSL", "version": "1.0.2k", "source": "embedded_string"},
                {"name": "OpenSSL", "version": "1.1.1w", "source": "embedded_string"},
                {"name": "zlib", "version": "1.2.11", "source": "soname"},
            ],
        },
    )
    v2_asset, v2_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="2",
        created_at=NOW - timedelta(days=1),
        details={
            "upload": {
                "filename": "svc-v2",
                "format_hint": "elf",
                "previous_asset_id": str(v1_asset.id),
            },
            "binary": {"format": "elf", "slices": []},
            "components": [
                {"name": "OpenSSL", "version": "1.0.2u", "source": "embedded_string"},
                {"name": "OpenSSL", "version": "1.1.1w", "source": "embedded_string"},
                {"name": "zlib", "version": "1.2.11", "source": "soname"},
                {"name": "zlib", "version": "1.3.1", "source": "soname"},
            ],
        },
    )
    _, v3_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="3",
        created_at=NOW,
        details={
            "upload": {
                "filename": "svc-v3",
                "format_hint": "elf",
                "previous_asset_id": str(v2_asset.id),
            },
            "binary": {"format": "elf", "slices": []},
            "components": [
                {"name": "OpenSSL", "version": "1.1.1w", "source": "embedded_string"},
                {"name": "zlib", "version": "1.2.11", "source": "soname"},
                {"name": "zlib", "version": "1.3.1", "source": "soname"},
            ],
        },
    )

    v2_inp = binary_summary.build_binary_summary_input(db_session, org.id, v2_scan.id)
    assert v2_inp.version_diff is not None
    assert v2_inp.version_diff.updated_components == (
        "OpenSSL: 1.0.2k -> 1.0.2u",
        "zlib: added 1.3.1",
    )

    v3_inp = binary_summary.build_binary_summary_input(db_session, org.id, v3_scan.id)
    assert v3_inp.version_diff is not None
    assert v3_inp.version_diff.updated_components == ("OpenSSL: removed 1.0.2u",)


def test_ios_posture_get_task_allow_mobileprovision_fallback_and_explicit_false(
    db_session: Session,
) -> None:
    org = make_org(db_session, "bin-ios-gta-org")
    _, fallback_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="a",
        details={
            "upload": {"filename": "fb.ipa", "format_hint": "zip"},
            "binary": {"format": "ipa", "slices": []},
            "ios": {
                "bundle_id": "com.acme.fb",
                "entitlements": {"get_task_allow": False},
                "mobileprovision": {"get_task_allow": True},
            },
        },
    )
    _, explicit_false_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="b",
        details={
            "upload": {"filename": "ef.ipa", "format_hint": "zip"},
            "binary": {"format": "ipa", "slices": []},
            "ios": {
                "bundle_id": "com.acme.ef",
                "entitlements": {"get_task_allow": False, "explicit_get_task_allow": False},
                "mobileprovision": {"get_task_allow": True},
            },
        },
    )

    fb_inp = binary_summary.build_binary_summary_input(db_session, org.id, fallback_scan.id)
    assert fb_inp.facts.capabilities.mobile_posture["get_task_allow"] is True

    ef_inp = binary_summary.build_binary_summary_input(db_session, org.id, explicit_false_scan.id)
    assert ef_inp.facts.capabilities.mobile_posture["get_task_allow"] is False


def test_ios_posture_ats_fine_grained_override_and_min_os_precedence(
    db_session: Session,
) -> None:
    org = make_org(db_session, "bin-ios-ats-org")
    _, ios14_override_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="c",
        details={
            "upload": {"filename": "ios14-override.ipa", "format_hint": "zip"},
            "binary": {"format": "ipa", "slices": []},
            "ios": {
                "bundle_id": "com.acme.ios14o",
                "min_os_version": "14.0",
                "ats": {
                    "allows_arbitrary_loads": True,
                    "has_fine_grained_override": True,
                    "allows_local_networking": False,
                },
            },
        },
    )
    _, ios9_override_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="d",
        details={
            "upload": {"filename": "ios9-override.ipa", "format_hint": "zip"},
            "binary": {"format": "ipa", "slices": []},
            "ios": {
                "bundle_id": "com.acme.ios9o",
                "min_os_version": "9.3",
                "ats": {
                    "allows_arbitrary_loads": True,
                    "has_fine_grained_override": True,
                },
            },
        },
    )
    _, ios14_global_scan = _binary_scan(
        db_session,
        org.id,
        digest_char="e",
        details={
            "upload": {"filename": "ios14-global.ipa", "format_hint": "zip"},
            "binary": {"format": "ipa", "slices": []},
            "ios": {
                "bundle_id": "com.acme.ios14g",
                "min_os_version": "14.0",
                "ats": {
                    "allows_arbitrary_loads": True,
                    "has_fine_grained_override": False,
                },
            },
        },
    )

    ios14_o = binary_summary.build_binary_summary_input(
        db_session, org.id, ios14_override_scan.id
    ).facts.capabilities.mobile_posture
    assert ios14_o["ats_allows_arbitrary_loads"] is False
    assert ios14_o["ats_has_ios10_override"] is True
    assert "ats_arbitrary_loads_pre_ios10_only" not in ios14_o

    ios9_o = binary_summary.build_binary_summary_input(
        db_session, org.id, ios9_override_scan.id
    ).facts.capabilities.mobile_posture
    assert ios9_o["ats_allows_arbitrary_loads"] is True
    assert ios9_o["ats_has_ios10_override"] is True
    assert ios9_o["ats_arbitrary_loads_pre_ios10_only"] is True

    ios14_g = binary_summary.build_binary_summary_input(
        db_session, org.id, ios14_global_scan.id
    ).facts.capabilities.mobile_posture
    assert ios14_g["ats_allows_arbitrary_loads"] is True
    assert "ats_has_ios10_override" not in ios14_g


def test_static_binary_populates_native_network_and_crypto_component_capabilities(
    db_session: Session,
) -> None:
    org = make_org(db_session, "bin-static-net-org")
    _, scan = _binary_scan(
        db_session,
        org.id,
        digest_char="f",
        details={
            "upload": {"filename": "static-svc", "format_hint": "elf"},
            "binary": {
                "format": "elf",
                "slices": [
                    {
                        "format": "elf",
                        "arch": "x86_64",
                        "bitness": 64,
                        "file_type": "executable",
                        "stripped": True,
                        "signed": False,
                        "libraries": [],
                    }
                ],
            },
            "components": [
                {"name": "libcurl", "version": "8.6.0", "source": "embedded_string"},
                {"name": "nghttp2", "version": "1.59.0", "source": "embedded_string"},
                {"name": "Mbed TLS", "version": "3.5.2", "source": "embedded_string"},
                {"name": "zlib", "version": "1.3.1", "source": "embedded_string"},
            ],
        },
    )

    inp = binary_summary.build_binary_summary_input(db_session, org.id, scan.id)
    assert inp.facts.capabilities.network_libraries == ("libcurl", "nghttp2", "Mbed TLS")
    assert inp.facts.capabilities.crypto_libraries == ("Mbed TLS",)

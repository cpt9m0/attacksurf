"""Unit tests for the `binary.android` scanner plugin (#105)."""

import json
from typing import Any
from uuid import uuid4

import pytest
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

from attacksurf.domain.assets import AssetType
from attacksurf.domain.findings import Confidence, Severity
from attacksurf.domain.net import ScannerRuntime
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scanners import MAX_ASSET_DETAILS_BYTES, AssetRef, ScanContext, ScannerError
from attacksurf.scanners.binary.android import BinaryAndroid

SHA256_VAL = "sha256:" + "a" * 64


class FakeSandboxRunner:
    def __init__(self, result: SandboxResult) -> None:
        self.result = result
        self.calls: list[tuple[str, object]] = []

    def run(self, analyzer: str, artifact_id: object) -> SandboxResult:
        self.calls.append((analyzer, artifact_id))
        return self.result


def _ctx(result: SandboxResult | None = None, *, with_artifact: bool = True) -> ScanContext:
    sandbox = FakeSandboxRunner(result or SandboxResult(0, b"{}"))
    runtime = ScannerRuntime(
        dns=StubDns(),  # type: ignore[arg-type]
        http=StubHttp(),  # type: ignore[arg-type]
        sandbox=sandbox,
    )
    return ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=AssetRef(type=AssetType.BINARY, value=SHA256_VAL),
        profile="binary_static",
        runtime=runtime,
        artifact_id=uuid4() if with_artifact else None,
    )


def _android_payload(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "package": "com.acme.app",
        "version_code": "10",
        "version_name": "2.0.0",
        "min_sdk": 26,
        "target_sdk": 34,
        "effective_target_sdk": 34,
        "permissions": ["android.permission.INTERNET"],
        "permissions_truncated": False,
        "dangerous_permissions": [],
        "debuggable": False,
        "allow_backup": False,
        "data_extraction_rules": False,
        "uses_cleartext_traffic": False,
        "network_security_config_ref": "@7F010000",
        "network_security_config": {
            "config_path": "res/xml/network_security_config.xml",
            "parsed": True,
            "base_cleartext_permitted": False,
            "base_trusts_user_cas": False,
            "cleartext_domains": [],
            "user_ca_domains": [],
            "debug_overrides_user_cas": True,
        },
        "exported_components": [
            {
                "kind": "activity",
                "name": "com.acme.app.MainActivity",
                "permission": None,
                "read_permission": None,
                "write_permission": None,
                "protected": False,
                "is_launcher": True,
                "explicit_exported": True,
            }
        ],
        "exported_components_truncated": False,
        "deep_links": [],
        "deep_links_truncated": False,
        "signing": {
            "signed": True,
            "schemes": ["v2"],
            "certificates": [
                {
                    "sha256": "0" * 64,
                    "subject": "Common Name: Acme Release, Organization: Acme Corp, Country: US",
                    "issuer": "Common Name: Acme Release, Organization: Acme Corp, Country: US",
                    "not_before": "2026-01-01T00:00:00+00:00",
                    "not_after": "2035-12-30T00:00:00+00:00",
                    "self_signed": True,
                    "is_debug": False,
                }
            ],
        },
    }
    base.update(overrides)
    return base


def _ok_bytes(**android_overrides: Any) -> bytes:
    return json.dumps(
        {
            "version": 1,
            "status": "ok",
            "format": "apk",
            "android": _android_payload(**android_overrides),
        }
    ).encode()


def test_binary_android_hardened_release_apk_produces_zero_findings() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    output = BinaryAndroid().run(_ctx(SandboxResult(0, _ok_bytes())), asset)

    assert output.findings == ()
    assert output.static_references is None
    android_details = output.observations[0].details["android"]
    assert isinstance(android_details, dict)
    assert android_details["package"] == "com.acme.app"


def test_binary_android_non_apk_format_returns_empty_output() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    payload = json.dumps({"version": 1, "status": "ok", "format": "ipa", "android": None}).encode()

    output = BinaryAndroid().run(_ctx(SandboxResult(0, payload)), asset)

    assert output.findings == ()
    assert output.observations == ()
    assert output.static_references is None


def test_binary_android_emits_all_nine_rules_and_provider_high_severity() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    payload = _ok_bytes(
        min_sdk=21,
        target_sdk=27,
        effective_target_sdk=27,
        debuggable=True,
        allow_backup=True,
        uses_cleartext_traffic=True,
        dangerous_permissions=["android.permission.CAMERA", "android.permission.READ_CONTACTS"],
        network_security_config={
            "config_path": "res/xml/network_security_config.xml",
            "parsed": True,
            "base_cleartext_permitted": True,
            "base_trusts_user_cas": True,
            "cleartext_domains": [],
            "user_ca_domains": [],
            "debug_overrides_user_cas": False,
        },
        exported_components=[
            {
                "kind": "activity",
                "name": "com.acme.app.MainActivity",
                "permission": None,
                "read_permission": None,
                "write_permission": None,
                "protected": False,
                "is_launcher": True,
                "explicit_exported": True,
            },
            {
                "kind": "service",
                "name": "com.acme.app.SyncService",
                "permission": None,
                "read_permission": None,
                "write_permission": None,
                "protected": False,
                "is_launcher": False,
                "explicit_exported": True,
            },
            {
                "kind": "provider",
                "name": "com.acme.app.DataProvider",
                "permission": None,
                "read_permission": None,
                "write_permission": None,
                "protected": False,
                "is_launcher": False,
                "explicit_exported": True,
            },
            {
                "kind": "receiver",
                "name": "com.acme.app.ProtectedReceiver",
                "permission": "com.acme.PERM",
                "read_permission": None,
                "write_permission": None,
                "protected": True,
                "is_launcher": False,
                "explicit_exported": True,
            },
        ],
        signing={
            "signed": True,
            "schemes": ["v1"],
            "certificates": [
                {
                    "sha256": "1" * 64,
                    "subject": "Common Name: Android Debug, Organization: Android",
                    "issuer": "Common Name: Android Debug, Organization: Android",
                    "not_before": "2026-01-01T00:00:00+00:00",
                    "not_after": "2035-12-30T00:00:00+00:00",
                    "self_signed": True,
                    "is_debug": True,
                }
            ],
        },
    )

    output = BinaryAndroid().run(_ctx(SandboxResult(0, payload)), asset)

    by_key = {(f.rule_id, f.location): f for f in output.findings}
    assert set(by_key) == {
        ("binary.android.debuggable", ""),
        ("binary.android.allow_backup", ""),
        ("binary.android.cleartext_traffic", ""),
        ("binary.android.user_cas_trusted", ""),
        ("binary.android.exported_component", "service:com.acme.app.SyncService"),
        ("binary.android.exported_component", "provider:com.acme.app.DataProvider"),
        ("binary.android.old_min_sdk", ""),
        ("binary.android.v1_signature_only", ""),
        ("binary.android.debug_certificate", ""),
        ("binary.android.dangerous_permissions", ""),
    }
    assert (
        by_key[("binary.android.exported_component", "provider:com.acme.app.DataProvider")].severity
        is Severity.HIGH
    )
    assert (
        by_key[("binary.android.exported_component", "service:com.acme.app.SyncService")].severity
        is None
    )
    assert all(f.confidence is Confidence.HIGH for f in output.findings)


def test_binary_android_cleartext_implicit_sdk_and_loopback_exemptions() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    # Implicit targetSdk < 28 without NSC flags cleartext; omitted allowBackup flags allow_backup.
    implicit = _ok_bytes(
        target_sdk=27,
        effective_target_sdk=27,
        allow_backup=None,
        data_extraction_rules=False,
        uses_cleartext_traffic=None,
        network_security_config_ref=None,
        network_security_config=None,
    )
    out_implicit = BinaryAndroid().run(_ctx(SandboxResult(0, implicit)), asset)
    assert {f.rule_id for f in out_implicit.findings} == {
        "binary.android.allow_backup",
        "binary.android.cleartext_traffic",
    }

    # Loopback-only cleartext_domains stays clean; dataExtractionRules clears implicit allowBackup.
    loopback_only = _ok_bytes(
        allow_backup=None,
        data_extraction_rules=True,
        network_security_config={
            "config_path": "res/xml/network_security_config.xml",
            "parsed": True,
            "base_cleartext_permitted": False,
            "base_trusts_user_cas": False,
            "cleartext_domains": ["localhost", "10.0.2.2", "127.0.0.1"],
            "user_ca_domains": [],
            "debug_overrides_user_cas": False,
        },
    )
    out_loopback = BinaryAndroid().run(_ctx(SandboxResult(0, loopback_only)), asset)
    assert out_loopback.findings == ()


def test_binary_android_debug_overrides_only_flags_when_debuggable_is_true() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    debuggable_payload = _ok_bytes(debuggable=True)
    out = BinaryAndroid().run(_ctx(SandboxResult(0, debuggable_payload)), asset)
    assert {f.rule_id for f in out.findings} == {
        "binary.android.debuggable",
        "binary.android.user_cas_trusted",
    }


def test_binary_android_extracts_and_filters_deep_link_references() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    payload = _ok_bytes(
        deep_links=[
            {
                "component": "c1",
                "scheme": "https",
                "host": "*.api.acme.example",
                "port": 443,
                "auto_verify": True,
            },
            {
                "component": "c2",
                "scheme": "http",
                "host": "cdn.thirdparty.org",
                "port": 8080,
                "auto_verify": False,
            },
            {
                "component": "c3",
                "scheme": "myapp",
                "host": "open",
                "port": None,
                "auto_verify": False,
            },
            {
                "component": "c4",
                "scheme": "myapp",
                "host": "deep.acme.example",
                "port": None,
                "auto_verify": False,
            },
            {
                "component": "c5",
                "scheme": "https",
                "host": "schemas.android.com",
                "port": None,
                "auto_verify": False,
            },
            {
                "component": "c6",
                "scheme": "https",
                "host": "bad host!",
                "port": None,
                "auto_verify": False,
            },
        ]
    )

    output = BinaryAndroid().run(_ctx(SandboxResult(0, payload)), asset)

    assert output.static_references is not None
    assert {(r.host, r.scheme, r.port, r.in_config) for r in output.static_references} == {
        ("api.acme.example", "https", None, True),
        ("cdn.thirdparty.org", "http", 8080, True),
        ("deep.acme.example", None, None, True),
    }


def test_binary_android_trims_oversized_observation_details_under_16kib() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    many_perms = [f"com.acme.permission.CUSTOM_{i:03d}_" + ("X" * 120) for i in range(180)]
    payload = _ok_bytes(permissions=many_perms)

    output = BinaryAndroid().run(_ctx(SandboxResult(0, payload)), asset)

    raw_bytes = json.dumps(output.observations[0].details).encode("utf-8")
    assert len(raw_bytes) <= MAX_ASSET_DETAILS_BYTES


def test_binary_android_nsc_cleartext_uses_target_sdk_default_ignoring_manifest_flag() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    # API 24+: parsed NSC overrides manifest android:usesCleartextTraffic, using targetSdk default.
    nsc_without_base = {
        "config_path": "res/xml/network_security_config.xml",
        "parsed": True,
        "base_cleartext_permitted": None,
        "base_trusts_user_cas": False,
        "cleartext_domains": [],
        "user_ca_domains": [],
        "debug_overrides_user_cas": False,
    }
    sdk27_manifest_false = _ok_bytes(
        min_sdk=27,
        target_sdk=27,
        effective_target_sdk=27,
        uses_cleartext_traffic=False,
        network_security_config=nsc_without_base,
    )
    out_sdk27 = BinaryAndroid().run(_ctx(SandboxResult(0, sdk27_manifest_false)), asset)
    assert len(out_sdk27.findings) == 1
    assert out_sdk27.findings[0].rule_id == "binary.android.cleartext_traffic"
    assert out_sdk27.findings[0].evidence[0].data["source"] == "nsc_implicit_target_sdk_under_28"

    sdk34_manifest_true = _ok_bytes(
        min_sdk=26,
        target_sdk=34,
        effective_target_sdk=34,
        uses_cleartext_traffic=True,
        network_security_config=nsc_without_base,
    )
    out_sdk34 = BinaryAndroid().run(_ctx(SandboxResult(0, sdk34_manifest_true)), asset)
    assert out_sdk34.findings == ()

    # When NSC failed to parse, manifest android:usesCleartextTraffic still applies.
    unparsed_nsc = _ok_bytes(
        min_sdk=26,
        target_sdk=34,
        effective_target_sdk=34,
        uses_cleartext_traffic=True,
        network_security_config={**nsc_without_base, "parsed": False},
    )
    out_unparsed = BinaryAndroid().run(_ctx(SandboxResult(0, unparsed_nsc)), asset)
    assert len(out_unparsed.findings) == 1
    assert out_unparsed.findings[0].evidence[0].data["source"] == "manifest_uses_cleartext_traffic"


def test_binary_android_trims_oversized_nsc_domains_and_signing_certs_under_16kib() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    long_domains = [f"d{i:02d}." + ("a" * 245) + ".org" for i in range(50)]
    nsc_payload = _ok_bytes(
        network_security_config={
            "config_path": "res/xml/network_security_config.xml",
            "parsed": True,
            "base_cleartext_permitted": False,
            "base_trusts_user_cas": False,
            "cleartext_domains": long_domains,
            "user_ca_domains": long_domains,
            "debug_overrides_user_cas": False,
        }
    )
    out_nsc = BinaryAndroid().run(_ctx(SandboxResult(0, nsc_payload)), asset)
    assert {f.rule_id for f in out_nsc.findings} == {
        "binary.android.cleartext_traffic",
        "binary.android.user_cas_trusted",
    }
    nsc_bytes = json.dumps(out_nsc.observations[0].details, ensure_ascii=False).encode("utf-8")
    assert len(nsc_bytes) <= MAX_ASSET_DETAILS_BYTES

    long_dn = "Common Name: " + ("C" * 499)
    certs = [
        {
            "sha256": f"{i:064x}",
            "subject": long_dn,
            "issuer": long_dn,
            "not_before": "2026-01-01T00:00:00+00:00",
            "not_after": "2035-12-30T00:00:00+00:00",
            "self_signed": True,
            "is_debug": i == 0,
        }
        for i in range(16)
    ]
    certs_payload = _ok_bytes(
        signing={
            "signed": True,
            "schemes": ["v2"],
            "certificates": certs,
        }
    )
    out_certs = BinaryAndroid().run(_ctx(SandboxResult(0, certs_payload)), asset)
    assert {f.rule_id for f in out_certs.findings} == {"binary.android.debug_certificate"}
    cert_bytes = json.dumps(out_certs.observations[0].details, ensure_ascii=False).encode("utf-8")
    assert len(cert_bytes) <= MAX_ASSET_DETAILS_BYTES


@pytest.mark.parametrize(
    ("result", "expected_msg"),
    [
        (SandboxResult(0, b"", timed_out=True), "timed out"),
        (SandboxResult(0, b"", output_exceeded=True), "size limit"),
        (SandboxResult(0, b"not json"), "invalid result"),
        (SandboxResult(0, b'{"version": 1, "version": 1}'), "invalid result"),
        (
            SandboxResult(
                3, json.dumps({"version": 1, "status": "rejected", "reason": "ratio_cap"}).encode()
            ),
            "ratio_cap",
        ),
        (
            SandboxResult(
                4, json.dumps({"version": 1, "status": "error", "reason": "parse_error"}).encode()
            ),
            "parse_error",
        ),
    ],
)
def test_binary_android_error_and_rejection_handling(
    result: SandboxResult, expected_msg: str
) -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    with pytest.raises(ScannerError, match=expected_msg):
        BinaryAndroid().run(_ctx(result), asset)


def test_binary_android_requires_runtime_and_artifact() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    with pytest.raises(ScannerError, match="not configured"):
        BinaryAndroid().run(_ctx(with_artifact=False), asset)

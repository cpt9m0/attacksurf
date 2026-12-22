"""Unit tests for the `binary.ios` scanner plugin and contract parser (#107)."""

import json
from typing import Any
from uuid import uuid4

import pytest
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

from attacksurf.domain.assets import AssetType
from attacksurf.domain.findings import Confidence, Severity
from attacksurf.domain.net import ScannerRuntime
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scanners import (
    MAX_ASSET_DETAILS_BYTES,
    MAX_EVIDENCE_BYTES,
    AssetRef,
    ScanContext,
    ScannerError,
)
from attacksurf.scanners.binary.ios import ANALYZER_NAME, BinaryIos
from attacksurf.scanners.binary.ios_output import parse_binary_ios_output

TARGET = AssetRef(type=AssetType.BINARY, value="sha256:" + "a" * 64)


class _FakeSandboxRunner:
    def __init__(self, result: SandboxResult) -> None:
        self.result = result
        self.calls: list[tuple[str, object]] = []

    def run(self, analyzer: str, artifact_id: object) -> SandboxResult:
        self.calls.append((analyzer, artifact_id))
        return self.result


def _base_ios(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "app_bundle": "Payload/Demo.app",
        "bundle_id": "com.acme.demo",
        "bundle_name": "Demo",
        "display_name": "Demo",
        "executable": "Demo",
        "version": "1",
        "short_version": "1.0.0",
        "min_os_version": "16.0",
        "platform_name": "iphoneos",
        "sdk_name": "iphoneos17.0",
        "device_families": ["iphone"],
        "usage_descriptions": [],
        "background_modes": [],
        "file_sharing_enabled": False,
        "ats": {
            "present": True,
            "allows_arbitrary_loads": False,
            "allows_arbitrary_loads_in_web_content": False,
            "allows_arbitrary_loads_for_media": False,
            "allows_local_networking": False,
            "has_fine_grained_override": False,
            "exception_domains": [],
            "exception_domains_truncated": False,
        },
        "url_types": [],
        "custom_url_schemes": [],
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
        "mobileprovision": None,
        "associated_domains": [],
        "associated_domains_truncated": False,
        "encryption": {"any_encrypted": False, "encrypted_binaries": []},
        "frameworks": [],
    }
    payload.update(overrides)
    return payload


def _ok(ios: dict[str, Any] | None, *, fmt: str = "ipa") -> SandboxResult:
    return SandboxResult(
        0,
        json.dumps({"version": 1, "status": "ok", "format": fmt, "ios": ios}).encode(),
    )


def test_scanner_runs_binary_ios_and_requires_runtime() -> None:
    scanner = BinaryIos()
    assert scanner.name == "binary.ios"
    assert scanner.grant.sandbox_analyzers == frozenset({ANALYZER_NAME})
    runner = _FakeSandboxRunner(_ok(None, fmt="apk"))
    artifact_id = uuid4()
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=TARGET,
        profile="binary_static",
        runtime=ScannerRuntime(dns=StubDns(), http=StubHttp(), sandbox=runner),  # type: ignore[arg-type]
        artifact_id=artifact_id,
    )
    out = scanner.run(ctx, TARGET)
    assert out.findings == ()
    assert runner.calls == [(ANALYZER_NAME, artifact_id)]

    missing_ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=TARGET,
        profile="binary_static",
        runtime=None,
        artifact_id=None,
    )
    with pytest.raises(ScannerError, match="not configured"):
        scanner.run(missing_ctx, TARGET)


def test_vulnerable_ipa_payload_emits_all_five_rules_and_associated_refs() -> None:
    ios = _base_ios(
        ats={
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
                    "requires_forward_secrecy": False,
                },
                {
                    "domain": "localhost",
                    "includes_subdomains": False,
                    "allows_insecure_http": True,
                    "minimum_tls_version": None,
                    "requires_forward_secrecy": True,
                },
            ],
            "exception_domains_truncated": False,
        },
        custom_url_schemes=["acme-pay", "vulnapp"],
        entitlements={
            "present": True,
            "get_task_allow": True,
            "explicit_get_task_allow": True,
            "aps_environment": "development",
            "application_identifier": "TEAM.com.acme.demo",
            "team_identifier": "TEAM",
            "associated_domains": ["applinks:app.acme.example"],
            "keychain_access_groups": [],
            "application_groups": [],
            "keys": ["com.apple.developer.associated-domains", "get-task-allow"],
        },
        mobileprovision={
            "name": "Dev Profile",
            "app_id_name": "Demo",
            "team_name": "Acme",
            "team_identifiers": ["TEAM"],
            "uuid": "uuid-1",
            "profile_type": "development",
            "creation_date": "2026-01-01T00:00:00+00:00",
            "expiration_date": "2027-01-01T00:00:00+00:00",
            "provisions_all_devices": False,
            "provisioned_devices_count": 2,
            "get_task_allow": True,
            "associated_domains": ["webcredentials:*.thirdparty.org"],
            "entitlement_keys": ["get-task-allow"],
            "developer_certificates": [
                {
                    "sha256": "b" * 64,
                    "subject": "CN=Dev",
                    "issuer": "CN=Dev",
                    "not_before": "2026-01-01T00:00:00+00:00",
                    "not_after": "2027-01-01T00:00:00+00:00",
                }
            ],
        },
        associated_domains=[
            {
                "raw": "applinks:app.acme.example",
                "service": "applinks",
                "host": "app.acme.example",
                "port": None,
                "wildcard": False,
                "mode": None,
            },
            {
                "raw": "webcredentials:*.thirdparty.org:8443?mode=developer",
                "service": "webcredentials",
                "host": "thirdparty.org",
                "port": 8443,
                "wildcard": True,
                "mode": "developer",
            },
            {
                "raw": "applinks:example.com",
                "service": "applinks",
                "host": "example.com",
                "port": None,
                "wildcard": False,
                "mode": None,
            },
            {
                "raw": "applinks:bad.invalid",
                "service": "applinks",
                "host": "bad.invalid",
                "port": None,
                "wildcard": False,
                "mode": None,
            },
        ],
        encryption={
            "any_encrypted": True,
            "encrypted_binaries": [
                {"path": "Payload/Demo.app/Demo", "arch": "arm64", "crypt_id": 1}
            ],
        },
    )

    out = parse_binary_ios_output(_ok(ios), target=TARGET)
    by_rule = {f.rule_id: f for f in out.findings}
    assert set(by_rule) == {
        "binary.ios.ats_disabled",
        "binary.ios.ats_exceptions",
        "binary.ios.get_task_allow",
        "binary.ios.encrypted_binary",
        "binary.ios.url_schemes",
    }
    assert by_rule["binary.ios.ats_exceptions"].evidence[0].data["exception_domains"] == [
        {
            "domain": "legacy.acme.example",
            "includes_subdomains": True,
            "reasons": [
                "allows_insecure_http",
                "min_tls:TLSv1.0",
                "forward_secrecy_disabled",
            ],
        }
    ]
    assert by_rule["binary.ios.get_task_allow"].evidence[0].data["sources"] == [
        "macho_entitlements",
        "mobileprovision",
    ]
    assert by_rule["binary.ios.encrypted_binary"].evidence[0].data["limited_analysis"] is True
    assert by_rule["binary.ios.url_schemes"].evidence[0].data["schemes"] == [
        "acme-pay",
        "vulnapp",
    ]
    assert all(f.confidence is Confidence.HIGH for f in out.findings)
    assert out.static_references is not None
    assert {(r.host, r.scheme, r.port, r.in_config) for r in out.static_references} == {
        ("app.acme.example", "https", None, True),
        ("thirdparty.org", "https", 8443, True),
    }


def test_macho_explicit_false_get_task_allow_overrides_mobileprovision() -> None:
    ios = _base_ios(
        entitlements={
            "present": True,
            "get_task_allow": False,
            "explicit_get_task_allow": False,
            "aps_environment": "production",
            "application_identifier": None,
            "team_identifier": None,
            "associated_domains": [],
            "keychain_access_groups": [],
            "application_groups": [],
            "keys": ["get-task-allow"],
        },
        mobileprovision={
            "name": "Dev",
            "app_id_name": None,
            "team_name": None,
            "team_identifiers": [],
            "uuid": None,
            "profile_type": "development",
            "creation_date": None,
            "expiration_date": None,
            "provisions_all_devices": False,
            "provisioned_devices_count": 1,
            "get_task_allow": True,
            "associated_domains": [],
            "entitlement_keys": ["get-task-allow"],
            "developer_certificates": [],
        },
    )
    out = parse_binary_ios_output(_ok(ios), target=TARGET)
    assert out.findings == ()


def test_loopback_ats_exception_is_ignored_while_media_and_pfs_flag() -> None:
    loopback = _base_ios(
        ats={
            "present": True,
            "allows_arbitrary_loads": False,
            "allows_arbitrary_loads_in_web_content": False,
            "allows_arbitrary_loads_for_media": False,
            "allows_local_networking": True,
            "exception_domains": [
                {
                    "domain": "127.0.0.1",
                    "includes_subdomains": False,
                    "allows_insecure_http": True,
                    "minimum_tls_version": "TLSv1.0",
                    "requires_forward_secrecy": False,
                }
            ],
            "exception_domains_truncated": False,
        }
    )
    assert parse_binary_ios_output(_ok(loopback), target=TARGET).findings == ()

    media = _base_ios(
        ats={
            "present": True,
            "allows_arbitrary_loads": False,
            "allows_arbitrary_loads_in_web_content": False,
            "allows_arbitrary_loads_for_media": True,
            "allows_local_networking": False,
            "exception_domains": [],
            "exception_domains_truncated": False,
        }
    )
    out = parse_binary_ios_output(_ok(media), target=TARGET)
    assert [f.rule_id for f in out.findings] == ["binary.ios.ats_exceptions"]
    assert out.findings[0].severity is None  # catalog default Severity.LOW
    assert Severity.LOW.value == "low"


def test_ats_fine_grained_override_suppresses_ats_disabled_on_ios10_plus() -> None:
    local_net = _base_ios(
        min_os_version="16.0",
        ats={
            "present": True,
            "allows_arbitrary_loads": True,
            "allows_arbitrary_loads_in_web_content": False,
            "allows_arbitrary_loads_for_media": False,
            "allows_local_networking": True,
            "has_fine_grained_override": True,
            "exception_domains": [],
            "exception_domains_truncated": False,
        },
    )
    assert parse_binary_ios_output(_ok(local_net), target=TARGET).findings == ()

    present_false = _base_ios(
        min_os_version="16.0",
        ats={
            "present": True,
            "allows_arbitrary_loads": True,
            "allows_arbitrary_loads_in_web_content": False,
            "allows_arbitrary_loads_for_media": False,
            "allows_local_networking": False,
            "has_fine_grained_override": True,
            "exception_domains": [],
            "exception_domains_truncated": False,
        },
    )
    assert parse_binary_ios_output(_ok(present_false), target=TARGET).findings == ()

    web_content = _base_ios(
        min_os_version="16.0",
        ats={
            "present": True,
            "allows_arbitrary_loads": True,
            "allows_arbitrary_loads_in_web_content": True,
            "allows_arbitrary_loads_for_media": False,
            "allows_local_networking": False,
            "has_fine_grained_override": True,
            "exception_domains": [
                {
                    "domain": "legacy.acme.example",
                    "includes_subdomains": False,
                    "allows_insecure_http": True,
                    "minimum_tls_version": None,
                    "requires_forward_secrecy": True,
                }
            ],
            "exception_domains_truncated": True,
        },
    )
    web_out = parse_binary_ios_output(_ok(web_content), target=TARGET)
    assert [f.rule_id for f in web_out.findings] == ["binary.ios.ats_exceptions"]
    assert web_out.findings[0].evidence[0].data["truncated"] is True

    pre_ios10 = _base_ios(
        min_os_version="9.3",
        ats={
            "present": True,
            "allows_arbitrary_loads": True,
            "allows_arbitrary_loads_in_web_content": False,
            "allows_arbitrary_loads_for_media": False,
            "allows_local_networking": True,
            "has_fine_grained_override": True,
            "exception_domains": [],
            "exception_domains_truncated": False,
        },
    )
    pre_out = parse_binary_ios_output(_ok(pre_ios10), target=TARGET)
    assert [f.rule_id for f in pre_out.findings] == ["binary.ios.ats_disabled"]
    assert pre_out.findings[0].evidence[0].data == {
        "allows_arbitrary_loads": True,
        "applies_to_pre_ios10_only": True,
        "min_os_version": "9.3",
    }


def test_large_ios_details_and_evidence_are_progressively_trimmed() -> None:
    ios = _base_ios(
        usage_descriptions=[f"NSExampleUsage{i}Description" for i in range(100)],
        frameworks=[
            {
                "name": f"Framework{i}" + "X" * 60,
                "bundle_id": f"com.acme.framework{i}.very.long.identifier",
                "short_version": "1.0.0",
                "version": "100",
                "path": f"Payload/Demo.app/Frameworks/Framework{i}.framework/Framework{i}",
                "signed": True,
                "encrypted": False,
            }
            for i in range(64)
        ],
        custom_url_schemes=[f"scheme-{i}-" + "a" * 50 for i in range(100)],
    )
    out = parse_binary_ios_output(_ok(ios), target=TARGET)
    assert len(out.observations) == 1
    encoded = json.dumps(out.observations[0].details, ensure_ascii=False).encode("utf-8")
    assert len(encoded) <= MAX_ASSET_DETAILS_BYTES
    for finding in out.findings:
        ev_bytes = json.dumps(finding.evidence[0].data, ensure_ascii=False).encode("utf-8")
        assert len(ev_bytes) <= MAX_EVIDENCE_BYTES


@pytest.mark.parametrize(
    ("result", "match"),
    [
        (SandboxResult(0, b"{}", timed_out=True), "timed out"),
        (SandboxResult(0, b"{}", output_exceeded=True), "size limit"),
        (SandboxResult(0, b"not json"), "invalid result"),
        (SandboxResult(0, b'{"version": 1, "version": 1}'), "invalid result"),
        (
            SandboxResult(
                0, json.dumps({"version": 1, "status": "ok", "format": "ipa", "ios": None}).encode()
            ),
            "invalid result",
        ),
        (
            SandboxResult(
                0,
                json.dumps(
                    {"version": 1, "status": "ok", "format": "apk", "ios": _base_ios()}
                ).encode(),
            ),
            "invalid result",
        ),
        (
            SandboxResult(
                3,
                json.dumps(
                    {"version": 1, "status": "rejected", "reason": "corrupt_binary"}
                ).encode(),
            ),
            "corrupt_binary",
        ),
        (
            SandboxResult(
                4,
                json.dumps({"version": 1, "status": "error", "reason": "parse_error"}).encode(),
            ),
            "parse_error",
        ),
        (
            SandboxResult(
                1,
                json.dumps({"version": 1, "status": "error", "reason": "parse_error"}).encode(),
            ),
            "invalid result",
        ),
    ],
)
def test_invalid_and_error_sandbox_results_raise_scanner_error(
    result: SandboxResult, match: str
) -> None:
    with pytest.raises(ScannerError, match=match):
        parse_binary_ios_output(result, target=TARGET)

"""Unit tests for the `binary.android.sdks` scanner and contract parser (#106)."""

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, date, datetime
from uuid import UUID, uuid4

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
from attacksurf.domain.scope import HttpPermission
from attacksurf.domain.vulnintel import ProductVulnerability
from attacksurf.scanners.binary.android_sdks import ANALYZER_NAME, BinaryAndroidSdks
from attacksurf.scanners.binary.android_sdks_output import (
    parse_binary_android_sdks_output,
)
from attacksurf.scanners.registry import registry

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
TARGET = AssetRef(type=AssetType.BINARY, value="sha256:" + "a" * 64)


class _StubVulnIntel:
    def __init__(self, by_cve: Mapping[str, ProductVulnerability] | None = None) -> None:
        self._by_cve = dict(by_cve or {})
        self.queries: list[tuple[str, ...]] = []

    def match_product(
        self, vendor: str, product: str, version: str
    ) -> tuple[ProductVulnerability, ...]:
        del vendor, product, version
        return ()

    def lookup_cves(self, cve_ids: Sequence[str]) -> Mapping[str, ProductVulnerability]:
        self.queries.append(tuple(cve_ids))
        return {cid: self._by_cve[cid] for cid in cve_ids if cid in self._by_cve}


class _StubSandbox:
    def __init__(self, result: SandboxResult) -> None:
        self._result = result
        self.calls: list[tuple[str, UUID]] = []

    def run(self, analyzer: str, artifact_id: UUID) -> SandboxResult:
        self.calls.append((analyzer, artifact_id))
        return self._result


def _cve(
    cve_id: str,
    *,
    cvss: float | None = None,
    in_kev: bool = False,
    epss: float | None = None,
    percentile: float | None = None,
) -> ProductVulnerability:
    return ProductVulnerability(
        cve_id=cve_id,
        description=f"NVD record for {cve_id}",
        published_at=datetime(2024, 5, 1, tzinfo=UTC),
        cvss_v3_score=cvss,
        cvss_v3_vector=None,
        cvss_v4_score=None,
        cvss_v4_vector=None,
        in_kev=in_kev,
        kev_date_added=date(2024, 6, 1) if in_kev else None,
        epss_score=epss,
        epss_percentile=percentile,
    )


def _ok_result(
    *,
    sdks: list[dict[str, object]] | None = None,
    vulnerable_packages: list[dict[str, object]] | None = None,
    synced_at: str = "2026-12-01T03:45:00+00:00",
    snapshot_sha: str = "a" * 64,
) -> SandboxResult:
    return SandboxResult(
        exit_code=0,
        stdout=json.dumps(
            {
                "version": 1,
                "status": "ok",
                "format": "apk",
                "android_sdks": {
                    "osv_snapshot": {
                        "snapshot_id": "20261201T034500Z-fixture1",
                        "synced_at": synced_at,
                        "sha256": snapshot_sha,
                    },
                    "build_metadata": {
                        "agp_version": "8.3.1",
                        "build_system": "Gradle",
                        "build_system_version": "8.6",
                        "kotlin_version": "1.9.22",
                    },
                    "sdks": sdks or [],
                    "sdks_truncated": False,
                    "vulnerable_packages": vulnerable_packages or [],
                },
            }
        ).encode("utf-8"),
    )


def test_scanner_registration_and_runtime_run() -> None:
    scanner = registry.get("binary.android.sdks")
    assert scanner.queue == "analysis"
    assert scanner.grant.http is HttpPermission.NONE
    assert scanner.grant.sandbox_analyzers == frozenset({ANALYZER_NAME})

    artifact_id = uuid4()
    sandbox = _StubSandbox(_ok_result(synced_at=datetime.now(UTC).isoformat()))
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=TARGET,
        profile="binary_static",
        runtime=ScannerRuntime(
            dns=StubDns(),  # type: ignore[arg-type]
            http=StubHttp(),  # type: ignore[arg-type]
            sandbox=sandbox,
            vuln_intel=_StubVulnIntel(),
        ),
        artifact_id=artifact_id,
    )
    out = BinaryAndroidSdks().run(ctx, TARGET)
    assert sandbox.calls == [(ANALYZER_NAME, artifact_id)]
    assert out.findings == ()
    assert len(out.observations) == 1

    bad_ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=TARGET,
        profile="binary_static",
        runtime=None,
        artifact_id=None,
    )
    with pytest.raises(ScannerError, match="not configured"):
        BinaryAndroidSdks().run(bad_ctx, TARGET)


def test_non_apk_format_returns_empty_scan_output() -> None:
    res = SandboxResult(
        exit_code=0,
        stdout=json.dumps(
            {"version": 1, "status": "ok", "format": "ipa", "android_sdks": None}
        ).encode("utf-8"),
    )
    out = parse_binary_android_sdks_output(res, target=TARGET, vuln_intel=_StubVulnIntel(), now=NOW)
    assert out.findings == ()
    assert out.observations == ()


def test_vulnerable_library_enriches_kev_epss_and_stores_sdk_inventory() -> None:
    res = _ok_result(
        sdks=[
            {
                "name": "OkHttp",
                "package": "com.squareup.okhttp3:okhttp",
                "versions": ["4.9.1"],
                "category": "networking",
                "is_tracker": False,
                "sources": ["dex_package", "meta_inf_version"],
                "evidence_paths": ["META-INF/com.squareup.okhttp3_okhttp.version", "classes.dex"],
            },
            {
                "name": "AppsFlyer",
                "package": "com.appsflyer:af-android-sdk",
                "versions": [],
                "category": "attribution",
                "is_tracker": True,
                "sources": ["dex_package"],
                "evidence_paths": ["classes.dex"],
            },
        ],
        vulnerable_packages=[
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
    )
    intel = _StubVulnIntel(
        {"CVE-2021-0341": _cve("CVE-2021-0341", cvss=7.5, in_kev=True, epss=0.45, percentile=0.95)}
    )

    out = parse_binary_android_sdks_output(res, target=TARGET, vuln_intel=intel, now=NOW)
    assert len(out.findings) == 1
    finding = out.findings[0]
    assert finding.rule_id == "binary.android.vulnerable_library"
    assert finding.location == "Maven:com.squareup.okhttp3:okhttp@4.9.1"
    # CVSS 7.5 (HIGH) bumped by CISA KEV -> CRITICAL
    assert finding.severity is Severity.CRITICAL
    assert finding.confidence is Confidence.HIGH
    ev = finding.evidence[0].data
    assert ev["sdk_name"] == "OkHttp"
    assert ev["kev_count"] == 1
    assert ev["max_epss"] == 0.45
    assert ev["fixed_versions"] == ["4.9.2"]
    assert isinstance(ev["vuln_set_sha256"], str)
    assert len(ev["vuln_set_sha256"]) == 64

    details = out.observations[0].details["android_sdks"]
    assert isinstance(details, dict)
    assert details["summary"] == {
        "total_sdks": 2,
        "versioned_sdks": 1,
        "vulnerable_sdks": 1,
        "tracker_count": 1,
        "tracker_categories": ["attribution"],
    }
    trackers = details["trackers"]
    assert isinstance(trackers, list)
    assert len(trackers) == 1
    assert isinstance(trackers[0], dict)
    assert trackers[0]["name"] == "AppsFlyer"


def test_vuln_set_digest_ignores_snapshot_date_and_epss_changes() -> None:
    vuln_pkg = {
        "ecosystem": "Maven",
        "name": "com.squareup.okhttp3:okhttp",
        "version": "4.9.1",
        "advisories": [
            {
                "id": "GHSA-3cqm-mf7h-prrj",
                "aliases": ["CVE-2021-0341"],
                "fixed_versions": ["4.9.2"],
                "cvss_score": 7.5,
                "summary": "OkHttp cert",
            }
        ],
    }
    out1 = parse_binary_android_sdks_output(
        _ok_result(
            vulnerable_packages=[vuln_pkg],
            synced_at="2026-12-01T00:00:00+00:00",
            snapshot_sha="a" * 64,
        ),
        target=TARGET,
        vuln_intel=_StubVulnIntel({"CVE-2021-0341": _cve("CVE-2021-0341", epss=0.1)}),
        now=NOW,
    )
    out2 = parse_binary_android_sdks_output(
        _ok_result(
            vulnerable_packages=[vuln_pkg],
            synced_at="2026-12-02T00:00:00+00:00",
            snapshot_sha="b" * 64,
        ),
        target=TARGET,
        vuln_intel=_StubVulnIntel({"CVE-2021-0341": _cve("CVE-2021-0341", epss=0.9)}),
        now=NOW,
    )
    assert (
        out1.findings[0].evidence[0].data["vuln_set_sha256"]
        == out2.findings[0].evidence[0].data["vuln_set_sha256"]
    )


def test_details_and_evidence_respect_byte_budgets() -> None:
    many_sdks = [
        {
            "name": f"Tracker SDK {i:03d} " + "x" * 30,
            "package": f"com.tracker{i:03d}:sdk",
            "versions": ["1.0.0"],
            "category": "analytics",
            "is_tracker": True,
            "sources": ["dex_package"],
            "evidence_paths": ["classes.dex"],
        }
        for i in range(250)
    ]
    many_advisories = [
        {
            "id": f"GHSA-0000-0000-{i:04d}",
            "aliases": [f"CVE-2024-{10000 + i}"],
            "fixed_versions": ["2.0.0"],
            "cvss_score": 7.5,
            "summary": "A" * 240,
        }
        for i in range(90)
    ]
    res = _ok_result(
        sdks=many_sdks,
        vulnerable_packages=[
            {
                "ecosystem": "Maven",
                "name": "com.example:huge",
                "version": "1.0.0",
                "advisories": many_advisories,
            }
        ],
    )
    out = parse_binary_android_sdks_output(res, target=TARGET, vuln_intel=_StubVulnIntel(), now=NOW)
    encoded_details = json.dumps(dict(out.observations[0].details), ensure_ascii=False).encode()
    assert len(encoded_details) <= MAX_ASSET_DETAILS_BYTES
    android_sdks_details = out.observations[0].details["android_sdks"]
    assert isinstance(android_sdks_details, dict)
    assert android_sdks_details["sdks_truncated"] is True
    encoded_ev = json.dumps(dict(out.findings[0].evidence[0].data), ensure_ascii=False).encode()
    assert len(encoded_ev) <= MAX_EVIDENCE_BYTES


@pytest.mark.parametrize(
    ("result", "match"),
    [
        (SandboxResult(None, b"", timed_out=True), "timed out"),
        (SandboxResult(0, b"x" * (1024 * 1024 + 1)), "size limit"),
        (SandboxResult(0, b'{"a":1,"a":2}'), "invalid result"),
        (
            SandboxResult(
                3, json.dumps({"version": 1, "status": "rejected", "reason": "ratio_cap"}).encode()
            ),
            "ratio_cap",
        ),
        (
            SandboxResult(
                3,
                json.dumps(
                    {"version": 1, "status": "rejected", "reason": "input_too_large"}
                ).encode(),
            ),
            "input_too_large",
        ),
        (
            SandboxResult(
                3,
                json.dumps(
                    {"version": 1, "status": "rejected", "reason": "too_many_packages"}
                ).encode(),
            ),
            "too_many_packages",
        ),
        (
            SandboxResult(
                4, json.dumps({"version": 1, "status": "error", "reason": "osv_db_stale"}).encode()
            ),
            "older than 7 days",
        ),
        (
            SandboxResult(
                4,
                json.dumps(
                    {"version": 1, "status": "error", "reason": "osv_db_unavailable"}
                ).encode(),
            ),
            "not available",
        ),
        (
            SandboxResult(
                0,
                json.dumps(
                    {"version": 1, "status": "ok", "format": "apk", "android_sdks": None}
                ).encode(),
            ),
            "invalid result",
        ),
        (
            SandboxResult(
                0,
                json.dumps(
                    {"version": 1, "status": "ok", "format": "elf", "android_sdks": {}}
                ).encode(),
            ),
            "invalid result",
        ),
    ],
)
def test_contract_rejections_and_errors(result: SandboxResult, match: str) -> None:
    with pytest.raises(ScannerError, match=match):
        parse_binary_android_sdks_output(
            result, target=TARGET, vuln_intel=_StubVulnIntel(), now=NOW
        )


def test_case_distinct_maven_packages_match_exact_sdk_and_vulnerability_status() -> None:
    res = _ok_result(
        sdks=[
            {
                "name": "Client Upper",
                "package": "com.example:Client",
                "versions": ["1.0.0"],
                "category": "library",
                "is_tracker": False,
                "sources": ["gradle_metadata"],
                "evidence_paths": ["META-INF/com/android/build/gradle/dependencies.pb"],
            },
            {
                "name": "client lower",
                "package": "com.example:client",
                "versions": ["9.0.0"],
                "category": "library",
                "is_tracker": False,
                "sources": ["pom_properties"],
                "evidence_paths": ["META-INF/maven/com.example/client/pom.properties"],
            },
        ],
        vulnerable_packages=[
            {
                "ecosystem": "Maven",
                "name": "com.example:client",
                "version": "9.0.0",
                "advisories": [
                    {
                        "id": "GHSA-0000-0000-0001",
                        "aliases": [],
                        "fixed_versions": ["9.0.1"],
                        "cvss_score": 7.5,
                        "summary": "Lowercase artifact bug",
                    }
                ],
            }
        ],
    )
    out = parse_binary_android_sdks_output(res, target=TARGET, vuln_intel=_StubVulnIntel(), now=NOW)
    assert len(out.findings) == 1
    finding = out.findings[0]
    assert finding.location == "Maven:com.example:client@9.0.0"
    ev = finding.evidence[0].data
    assert ev["sdk_name"] == "client lower"
    assert ev["sources"] == ["pom_properties"]
    assert ev["evidence_paths"] == ["META-INF/maven/com.example/client/pom.properties"]

    details = out.observations[0].details["android_sdks"]
    assert isinstance(details, dict)
    sdks = details["sdks"]
    assert isinstance(sdks, list)
    by_pkg = {item["package"]: item for item in sdks if isinstance(item, dict)}
    assert by_pkg["com.example:Client"]["vulnerable"] is False
    assert by_pkg["com.example:client"]["vulnerable"] is True

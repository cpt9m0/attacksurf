"""Unit tests for the `code.deps` scanner and contract parser (#93, ADR 0018)."""

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, date, datetime
from uuid import UUID, uuid4

import pytest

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
from attacksurf.scanners.code.deps import ANALYZER_NAME, CodeDeps
from attacksurf.scanners.code.deps_output import RULE_ID, parse_deps_output
from attacksurf.scanners.registry import registry
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
TARGET = AssetRef(type=AssetType.REPO, value="upload/demo")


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


def _ok_payload(
    *,
    packages: list[dict[str, object]],
    sources: list[dict[str, object]] | None = None,
    synced_at: str = "2026-12-01T03:45:00+00:00",
    snapshot_sha: str = "a" * 64,
    skipped_sample: list[dict[str, str]] | None = None,
) -> SandboxResult:
    return SandboxResult(
        exit_code=0,
        stdout=json.dumps(
            {
                "version": 1,
                "status": "ok",
                "osv_snapshot": {
                    "snapshot_id": "20261201T034500Z-fixture1",
                    "synced_at": synced_at,
                    "sha256": snapshot_sha,
                },
                "extraction": {
                    "format": "zip",
                    "files": 4,
                    "total_bytes": 1024,
                    "skipped": len(skipped_sample or []),
                    "skipped_sample": skipped_sample or [],
                },
                "sources": sources or [],
                "packages": packages,
            }
        ).encode("utf-8"),
    )


def test_code_deps_registration_and_networkless_grant() -> None:
    scanner = registry.get("code.deps")
    assert scanner.name == "code.deps"
    assert scanner.asset_types == frozenset({AssetType.REPO})
    assert scanner.queue == "analysis"
    assert scanner.requires_verification is False
    assert scanner.grant.http is HttpPermission.NONE
    assert scanner.grant.dns_lookups == 0
    assert scanner.grant.sandbox_analyzers == frozenset({ANALYZER_NAME})


def test_parse_deps_output_enriches_kev_epss_bumps_severity_and_sets_confidence() -> None:
    payload = _ok_payload(
        sources=[
            {"path": "uv.lock", "ecosystem": "PyPI", "kind": "lockfile"},
            {"path": "package-lock.json", "ecosystem": "npm", "kind": "lockfile"},
            {"path": "go.mod", "ecosystem": "Go", "kind": "lockfile"},
            {"path": "legacy/requirements.txt", "ecosystem": "PyPI", "kind": "manifest"},
        ],
        packages=[
            {
                "ecosystem": "PyPI",
                "name": "requests",
                "version": "2.31.0",
                "source_path": "uv.lock",
                "source_kind": "lockfile",
                "scope": "runtime",
                "direct": True,
                "advisories": [
                    {
                        "id": "GHSA-9wx4-h78v-vm56",
                        "aliases": ["CVE-2024-35195"],
                        "fixed_versions": ["2.32.0"],
                        "cvss_score": 5.6,
                        "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N",
                        "summary": "Session verify bug",
                    }
                ],
            },
            {
                "ecosystem": "npm",
                "name": "minimist",
                "version": "1.2.5",
                "source_path": "package-lock.json",
                "source_kind": "lockfile",
                "scope": "dev",
                "direct": False,
                "advisories": [
                    {
                        "id": "GHSA-xvch-5gv4-984h",
                        "aliases": ["CVE-2021-44906"],
                        "fixed_versions": ["1.2.6"],
                        "cvss_score": None,  # falls back to NVD CVSS from vuln_intel
                        "cvss_vector": None,
                        "summary": "Prototype pollution",
                    }
                ],
            },
            {
                "ecosystem": "Go",
                "name": "golang.org/x/net",
                "version": "0.20.0",
                "source_path": "go.mod",
                "source_kind": "lockfile",
                "scope": "unknown",
                "direct": True,
                "advisories": [
                    {
                        "id": "GO-2024-2687",
                        "aliases": ["CVE-2023-45288"],
                        "fixed_versions": ["0.23.0"],
                        "cvss_score": 7.5,
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                        "summary": "HTTP/2 CONTINUATION flood",
                    }
                ],
            },
            {
                "ecosystem": "PyPI",
                "name": "flask",
                "version": "2.0.0",
                "source_path": "legacy/requirements.txt",
                "source_kind": "manifest",
                "scope": "unknown",
                "direct": True,
                "advisories": [
                    {
                        "id": "GHSA-m2qf-hxjv-5gpq",
                        "aliases": ["CVE-2023-30861"],
                        "fixed_versions": ["2.3.2"],
                        "cvss_score": 7.5,
                        "cvss_vector": None,
                        "summary": "Cookie leak",
                    }
                ],
            },
        ],
    )
    intel = _StubVulnIntel(
        {
            "CVE-2024-35195": _cve("CVE-2024-35195", in_kev=True, epss=0.12345, percentile=0.87654),
            "CVE-2021-44906": _cve(
                "CVE-2021-44906", cvss=9.8, in_kev=False, epss=0.71, percentile=0.98
            ),
        }
    )

    output = parse_deps_output(payload, target=TARGET, vuln_intel=intel, now=NOW)

    assert len(intel.queries) == 1
    by_loc = {f.location: f for f in output.findings}
    assert set(by_loc) == {
        "PyPI:requests@2.31.0",
        "PyPI:flask@2.0.0",
        "npm:minimist@1.2.5",
        "Go:golang.org/x/net@0.20.0",
    }
    assert all(f.rule_id == RULE_ID for f in output.findings)

    # PyPI requests: CVSS 5.6 (MEDIUM) bumped to HIGH due to CISA KEV!
    req_finding = by_loc["PyPI:requests@2.31.0"]
    assert req_finding.severity is Severity.HIGH
    assert req_finding.confidence is Confidence.HIGH
    req_ev = req_finding.evidence[0].data
    assert req_ev["kev_count"] == 1
    assert req_ev["max_epss"] == 0.1235
    assert req_ev["dev_only"] is False
    assert req_ev["direct"] is True

    # npm minimist: CVSS 9.8 fallback from NVD -> CRITICAL, dev transitive
    min_finding = by_loc["npm:minimist@1.2.5"]
    assert min_finding.severity is Severity.CRITICAL
    assert min_finding.confidence is Confidence.HIGH
    min_ev = min_finding.evidence[0].data
    assert min_ev["scope"] == "dev"
    assert min_ev["dev_only"] is True
    assert min_ev["direct"] is False

    # Manifest-only flask -> Confidence.LOW
    flask_finding = by_loc["PyPI:flask@2.0.0"]
    assert flask_finding.confidence is Confidence.LOW
    assert flask_finding.evidence[0].data["source_kind"] == "manifest"

    # Observation metadata includes snapshot date/hash and ecosystems
    deps_details = output.observations[0].details["deps_scan"]
    assert isinstance(deps_details, dict)
    assert deps_details["ecosystems"] == ["Go", "PyPI", "npm"]
    assert deps_details["vulnerable_packages"] == 4


def test_same_package_in_manifest_and_lockfile_groups_once_with_high_confidence_and_runtime() -> (
    None
):
    payload = _ok_payload(
        packages=[
            {
                "ecosystem": "npm",
                "name": "lodash",
                "version": "4.17.20",
                "source_path": "sub-a/package-lock.json",
                "source_kind": "lockfile",
                "scope": "dev",
                "direct": False,
                "advisories": [
                    {
                        "id": "GHSA-35jh-r3h4-6jhm",
                        "aliases": ["CVE-2021-23337"],
                        "fixed_versions": ["4.17.21"],
                        "cvss_score": 7.2,
                    }
                ],
            },
            {
                "ecosystem": "npm",
                "name": "lodash",
                "version": "4.17.20",
                "source_path": "sub-b/package-lock.json",
                "source_kind": "lockfile",
                "scope": "runtime",
                "direct": True,
                "advisories": [
                    {
                        "id": "GHSA-35jh-r3h4-6jhm",
                        "aliases": ["CVE-2021-23337"],
                        "fixed_versions": ["4.17.21"],
                        "cvss_score": 7.2,
                    }
                ],
            },
        ]
    )

    output = parse_deps_output(payload, target=TARGET, vuln_intel=_StubVulnIntel(), now=NOW)
    assert len(output.findings) == 1
    ev = output.findings[0].evidence[0].data
    assert ev["scope"] == "runtime"
    assert ev["dev_only"] is False
    assert ev["direct"] is True
    assert len(ev["sources"]) == 2  # type: ignore[arg-type]


def test_package_seen_in_dev_and_unknown_scope_is_not_reported_dev_only() -> None:
    advisories = [
        {
            "id": "GHSA-35jh-r3h4-6jhm",
            "aliases": ["CVE-2021-23337"],
            "fixed_versions": ["4.17.21"],
            "cvss_score": 7.2,
        }
    ]
    payload = _ok_payload(
        packages=[
            {
                "ecosystem": "npm",
                "name": "lodash",
                "version": "4.17.20",
                "source_path": "tools/package-lock.json",
                "source_kind": "lockfile",
                "scope": "dev",
                "direct": True,
                "advisories": advisories,
            },
            {
                "ecosystem": "npm",
                "name": "lodash",
                "version": "4.17.20",
                "source_path": "app/package.json",
                "source_kind": "manifest",
                "scope": "unknown",
                "direct": True,
                "advisories": advisories,
            },
        ]
    )

    output = parse_deps_output(payload, target=TARGET, vuln_intel=_StubVulnIntel(), now=NOW)

    assert len(output.findings) == 1
    ev = output.findings[0].evidence[0].data
    assert ev["scope"] == "unknown"
    assert ev["dev_only"] is None
    assert len(ev["sources"]) == 2  # type: ignore[arg-type]


def test_vuln_set_digest_is_stable_across_epss_and_snapshot_changes() -> None:
    pkg = [
        {
            "ecosystem": "PyPI",
            "name": "requests",
            "version": "2.31.0",
            "source_path": "uv.lock",
            "source_kind": "lockfile",
            "scope": "runtime",
            "direct": True,
            "advisories": [
                {
                    "id": "GHSA-9wx4-h78v-vm56",
                    "aliases": ["CVE-2024-35195"],
                    "fixed_versions": ["2.32.0"],
                    "cvss_score": 5.6,
                }
            ],
        }
    ]
    out1 = parse_deps_output(
        _ok_payload(packages=pkg, snapshot_sha="a" * 64),
        target=TARGET,
        vuln_intel=_StubVulnIntel({"CVE-2024-35195": _cve("CVE-2024-35195", epss=0.10)}),
        now=NOW,
    )
    out2 = parse_deps_output(
        _ok_payload(packages=pkg, snapshot_sha="b" * 64),
        target=TARGET,
        vuln_intel=_StubVulnIntel({"CVE-2024-35195": _cve("CVE-2024-35195", epss=0.95)}),
        now=NOW,
    )
    assert (
        out1.findings[0].evidence[0].data["vuln_set_sha256"]
        == out2.findings[0].evidence[0].data["vuln_set_sha256"]
    )


def test_parse_deps_output_rejects_stale_snapshot_and_error_outcomes() -> None:
    stale = _ok_payload(packages=[], synced_at="2026-11-20T00:00:00+00:00")
    with pytest.raises(ScannerError, match="older than 7 days"):
        parse_deps_output(stale, target=TARGET, vuln_intel=_StubVulnIntel(), now=NOW)

    with pytest.raises(ScannerError, match="timed out"):
        parse_deps_output(
            SandboxResult(None, b"", timed_out=True),
            target=TARGET,
            vuln_intel=_StubVulnIntel(),
            now=NOW,
        )

    with pytest.raises(ScannerError, match="size limit"):
        parse_deps_output(
            SandboxResult(None, b"", output_exceeded=True),
            target=TARGET,
            vuln_intel=_StubVulnIntel(),
            now=NOW,
        )

    for reason, expected in (
        ("osv_db_stale", "older than 7 days"),
        ("osv_db_unavailable", "not available"),
        ("tool_failed", "tool_failed"),
    ):
        res = SandboxResult(
            4, json.dumps({"version": 1, "status": "error", "reason": reason}).encode()
        )
        with pytest.raises(ScannerError, match=expected):
            parse_deps_output(res, target=TARGET, vuln_intel=_StubVulnIntel(), now=NOW)

    rej = SandboxResult(
        3, json.dumps({"version": 1, "status": "rejected", "reason": "ratio_cap"}).encode()
    )
    with pytest.raises(ScannerError, match="ratio_cap"):
        parse_deps_output(rej, target=TARGET, vuln_intel=_StubVulnIntel(), now=NOW)

    # Duplicate keys or unknown fields rejected
    dup = SandboxResult(0, b'{"version":1,"version":1,"status":"ok"}')
    with pytest.raises(ScannerError, match="invalid result"):
        parse_deps_output(dup, target=TARGET, vuln_intel=_StubVulnIntel(), now=NOW)


def test_evidence_and_details_stay_within_byte_caps() -> None:
    long_skipped = [{"path": f"dir/{i:02d}/" + ("x" * 240), "reason": "symlink"} for i in range(50)]
    many_advisories = [
        {
            "id": f"GHSA-0000-{i:04d}-9999",
            "aliases": [f"CVE-2024-{10000 + i}"],
            "fixed_versions": [f"1.{i}.0"],
            "cvss_score": 7.5,
            "summary": "S" * 240,
        }
        for i in range(40)
    ]
    payload = _ok_payload(
        skipped_sample=long_skipped,
        packages=[
            {
                "ecosystem": "PyPI",
                "name": "huge-pkg",
                "version": "1.0.0",
                "source_path": "uv.lock",
                "source_kind": "lockfile",
                "scope": "runtime",
                "direct": True,
                "advisories": many_advisories,
            }
        ],
    )
    out = parse_deps_output(payload, target=TARGET, vuln_intel=_StubVulnIntel(), now=NOW)
    ev_bytes = len(json.dumps(out.findings[0].evidence[0].data).encode("utf-8"))
    det_bytes = len(json.dumps(out.observations[0].details).encode("utf-8"))
    assert ev_bytes <= MAX_EVIDENCE_BYTES
    assert det_bytes <= MAX_ASSET_DETAILS_BYTES


def test_code_deps_scanner_run_invokes_osv_scanner_analyzer() -> None:
    artifact_id = uuid4()
    sandbox = _StubSandbox(_ok_payload(packages=[], synced_at=datetime.now(UTC).isoformat()))
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=TARGET,
        profile="code",
        runtime=ScannerRuntime(
            dns=StubDns(),  # type: ignore[arg-type]
            http=StubHttp(),  # type: ignore[arg-type]
            sandbox=sandbox,
            vuln_intel=_StubVulnIntel(),
        ),
        artifact_id=artifact_id,
    )
    output = CodeDeps().run(ctx, TARGET)
    assert sandbox.calls == [(ANALYZER_NAME, artifact_id)]
    assert output.findings == ()

    with pytest.raises(ScannerError, match="guarded runtime"):
        CodeDeps().run(ScanContext(uuid4(), uuid4(), TARGET, "code"), TARGET)
    with pytest.raises(ScannerError, match="no artifact"):
        CodeDeps().run(
            ScanContext(uuid4(), uuid4(), TARGET, "code", runtime=ctx.runtime, artifact_id=None),
            TARGET,
        )


def test_fixed_versions_order_is_stable_when_epss_reorders_advisories() -> None:
    def packages() -> list[dict[str, object]]:
        return [
            {
                "ecosystem": "PyPI",
                "name": "requests",
                "version": "2.31.0",
                "source_path": "uv.lock",
                "source_kind": "lockfile",
                "scope": "runtime",
                "direct": True,
                "advisories": [
                    {
                        "id": "GHSA-aaaa-bbbb-cccc",
                        "aliases": ["CVE-2024-0001"],
                        "fixed_versions": ["2.32.0"],
                        "cvss_score": 5.6,
                    },
                    {
                        "id": "GHSA-dddd-eeee-ffff",
                        "aliases": ["CVE-2024-0002"],
                        "fixed_versions": ["2.31.1"],
                        "cvss_score": 5.6,
                    },
                ],
            }
        ]

    out1 = parse_deps_output(
        _ok_payload(packages=packages()),
        target=TARGET,
        vuln_intel=_StubVulnIntel(
            {
                "CVE-2024-0001": _cve("CVE-2024-0001", epss=0.10),
                "CVE-2024-0002": _cve("CVE-2024-0002", epss=0.90),
            }
        ),
        now=NOW,
    )
    out2 = parse_deps_output(
        _ok_payload(packages=packages()),
        target=TARGET,
        vuln_intel=_StubVulnIntel(
            {
                "CVE-2024-0001": _cve("CVE-2024-0001", epss=0.90),
                "CVE-2024-0002": _cve("CVE-2024-0002", epss=0.10),
            }
        ),
        now=NOW,
    )

    ev1 = out1.findings[0].evidence[0].data
    ev2 = out2.findings[0].evidence[0].data
    assert ev1["fixed_versions"] == ev2["fixed_versions"] == ["2.31.1", "2.32.0"]
    assert ev1["vuln_set_sha256"] == ev2["vuln_set_sha256"]


def test_parse_deps_output_accepts_v2_frameworks_and_manifest_paths() -> None:
    raw = json.loads(_ok_payload(packages=[]).stdout.decode("utf-8"))
    raw["version"] = 2
    raw["sources"] = [{"path": "requirements.txt", "ecosystem": "PyPI", "kind": "manifest"}]
    raw["frameworks"] = ["FastAPI", "SQLAlchemy"]
    result = SandboxResult(
        exit_code=0,
        stdout=json.dumps(raw).encode("utf-8"),
        timed_out=False,
        output_exceeded=False,
    )
    output = parse_deps_output(result, target=TARGET, vuln_intel=_StubVulnIntel(), now=NOW)
    deps_scan = output.observations[0].details["deps_scan"]
    assert isinstance(deps_scan, dict)
    assert deps_scan["frameworks"] == ["FastAPI", "SQLAlchemy"]
    assert deps_scan["manifest_paths"] == ["requirements.txt"]

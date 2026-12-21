"""Unit tests for the `binary.native` scanner plugin (#102)."""

import json
from datetime import UTC, date, datetime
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
from attacksurf.domain.vulnintel import ProductVulnerability
from attacksurf.scanners.binary.native import BinaryNative

SHA256_VAL = "sha256:" + "a" * 64


class FakeSandboxRunner:
    def __init__(self, result: SandboxResult) -> None:
        self.result = result
        self.calls: list[tuple[str, object]] = []

    def run(self, analyzer: str, artifact_id: object) -> SandboxResult:
        self.calls.append((analyzer, artifact_id))
        return self.result


class _FakeVulnIntel:
    def __init__(
        self, catalog: dict[tuple[str, str, str], tuple[ProductVulnerability, ...]] | None = None
    ) -> None:
        self._catalog = catalog or {}
        self.calls: list[tuple[str, str, str]] = []

    def match_product(
        self, vendor: str, product: str, version: str
    ) -> tuple[ProductVulnerability, ...]:
        key = (vendor, product, version)
        self.calls.append(key)
        return self._catalog.get(key, ())

    def lookup_cves(self, cve_ids: object) -> dict[str, ProductVulnerability]:
        del cve_ids
        return {}


def _vuln(
    cve_id: str,
    *,
    cvss: float | None = 7.5,
    in_kev: bool = False,
    epss: float | None = 0.5,
) -> ProductVulnerability:
    return ProductVulnerability(
        cve_id=cve_id,
        description=f"Vulnerability {cve_id}",
        published_at=datetime(2022, 3, 15, tzinfo=UTC),
        cvss_v3_score=cvss,
        cvss_v3_vector=None,
        cvss_v4_score=None,
        cvss_v4_vector=None,
        in_kev=in_kev,
        kev_date_added=date(2022, 4, 1) if in_kev else None,
        epss_score=epss,
        epss_percentile=0.9 if epss is not None else None,
    )


def _ctx(
    result: SandboxResult | None = None,
    *,
    with_artifact: bool = True,
    intel: _FakeVulnIntel | None = None,
) -> ScanContext:
    sandbox = FakeSandboxRunner(result or SandboxResult(0, b"{}"))
    runtime = ScannerRuntime(
        dns=StubDns(),  # type: ignore[arg-type]
        http=StubHttp(),  # type: ignore[arg-type]
        sandbox=sandbox,
        vuln_intel=intel,
    )
    return ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=AssetRef(type=AssetType.BINARY, value=SHA256_VAL),
        profile="binary_static",
        runtime=runtime,
        artifact_id=uuid4() if with_artifact else None,
    )


def _ok_payload(
    fmt: str,
    slices: list[dict[str, Any]],
    *,
    components: list[dict[str, Any]] | None = None,
) -> bytes:
    payload: dict[str, Any] = {"version": 1, "status": "ok", "format": fmt, "slices": slices}
    if components is not None:
        payload["components"] = components
    return json.dumps(payload).encode()


def _elf_slice(
    *,
    file_type: str = "executable",
    pie: bool | None = True,
    nx: bool = True,
    relro: str | None = "full",
    stack_canary: bool | None = True,
    fortify: bool | None = True,
    rpath: list[str] | None = None,
    runpath: list[str] | None = None,
    unsafe_rpath: list[str] | None = None,
    libraries: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "index": 0,
        "format": "elf",
        "arch": "x86_64",
        "bitness": 64,
        "endianness": "little",
        "file_type": file_type,
        "soname": None,
        "libraries": libraries or ["libc.so.6"],
        "libraries_truncated": False,
        "stripped": True,
        "signed": False,
        "hardening": {
            "pie": pie,
            "nx": nx,
            "relro": relro,
            "stack_canary": stack_canary,
            "fortify": fortify,
            "rpath": rpath or [],
            "runpath": unsafe_rpath or [] if runpath is None else runpath,
            "unsafe_rpath": unsafe_rpath or [],
        },
    }


def _pe_slice(
    *,
    bitness: int = 64,
    dynamic_base: bool = True,
    high_entropy_va: bool | None = True,
    nx_compat: bool = True,
    cfg: bool = True,
    signed: bool = True,
) -> dict[str, Any]:
    return {
        "index": 0,
        "format": "pe",
        "arch": "x86_64" if bitness == 64 else "x86",
        "bitness": bitness,
        "endianness": "little",
        "file_type": "executable",
        "soname": None,
        "libraries": [],
        "libraries_truncated": False,
        "stripped": True,
        "signed": signed,
        "hardening": {
            "dynamic_base": dynamic_base,
            "high_entropy_va": high_entropy_va,
            "nx_compat": nx_compat,
            "cfg": cfg,
            "signed": signed,
        },
    }


def _macho_slice(
    *,
    index: int = 0,
    arch: str = "arm64",
    file_type: str = "executable",
    pie: bool | None = True,
    signed: bool = True,
    hardened_runtime: bool = True,
    get_task_allow: bool = False,
) -> dict[str, Any]:
    return {
        "index": index,
        "format": "macho",
        "arch": arch,
        "bitness": 64,
        "endianness": "little",
        "file_type": file_type,
        "soname": None,
        "libraries": [],
        "libraries_truncated": False,
        "stripped": True,
        "signed": signed,
        "hardening": {
            "pie": pie,
            "signed": signed,
            "hardened_runtime": hardened_runtime,
            "get_task_allow": get_task_allow,
        },
    }


def test_elf_hardened_produces_zero_findings_and_metadata_observation() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    out = BinaryNative().run(_ctx(SandboxResult(0, _ok_payload("elf", [_elf_slice()]))), asset)

    assert out.findings == ()
    assert len(out.observations) == 1
    assert out.observations[0].details["binary"]["format"] == "elf"  # type: ignore[index]


def test_elf_unhardened_emits_all_expected_findings() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    sl = _elf_slice(
        pie=False,
        nx=False,
        relro="none",
        stack_canary=False,
        fortify=False,
        unsafe_rpath=[".", "/tmp/evil"],  # noqa: S108
    )
    out = BinaryNative().run(_ctx(SandboxResult(0, _ok_payload("elf", [sl]))), asset)

    assert {f.rule_id for f in out.findings} == {
        "binary.hardening.no_pie",
        "binary.hardening.no_nx",
        "binary.hardening.no_relro",
        "binary.hardening.no_stack_canary",
        "binary.hardening.no_fortify",
        "binary.hardening.unsafe_rpath",
    }
    assert all(f.location == "" for f in out.findings)


def test_elf_partial_relro_static_and_relocatable_edge_cases() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    partial = BinaryNative().run(
        _ctx(SandboxResult(0, _ok_payload("elf", [_elf_slice(relro="partial")]))), asset
    )
    assert [f.rule_id for f in partial.findings] == ["binary.hardening.partial_relro"]

    static_elf = BinaryNative().run(
        _ctx(
            SandboxResult(
                0, _ok_payload("elf", [_elf_slice(relro=None, stack_canary=None, fortify=None)])
            )
        ),
        asset,
    )
    assert static_elf.findings == ()

    relocatable = BinaryNative().run(
        _ctx(
            SandboxResult(
                0,
                _ok_payload(
                    "elf",
                    [
                        _elf_slice(
                            file_type="relocatable",
                            pie=False,
                            nx=False,
                            relro="none",
                            stack_canary=False,
                            fortify=False,
                        )
                    ],
                ),
            )
        ),
        asset,
    )
    assert relocatable.findings == ()


def test_pe_hardened_and_unhardened_64_vs_32() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    assert (
        BinaryNative().run(_ctx(SandboxResult(0, _ok_payload("pe", [_pe_slice()]))), asset).findings
        == ()
    )

    unhardened64 = BinaryNative().run(
        _ctx(
            SandboxResult(
                0,
                _ok_payload(
                    "pe",
                    [
                        _pe_slice(
                            bitness=64,
                            dynamic_base=False,
                            high_entropy_va=False,
                            nx_compat=False,
                            cfg=False,
                            signed=False,
                        )
                    ],
                ),
            )
        ),
        asset,
    )
    assert {f.rule_id for f in unhardened64.findings} == {
        "binary.hardening.no_dynamic_base",
        "binary.hardening.no_high_entropy_va",
        "binary.hardening.no_nx",
        "binary.hardening.no_cfg",
        "binary.hardening.unsigned",
    }

    unhardened32 = BinaryNative().run(
        _ctx(
            SandboxResult(
                0,
                _ok_payload(
                    "pe",
                    [
                        _pe_slice(
                            bitness=32,
                            dynamic_base=False,
                            high_entropy_va=None,
                            nx_compat=False,
                            cfg=False,
                            signed=False,
                        )
                    ],
                ),
            )
        ),
        asset,
    )
    assert {f.rule_id for f in unhardened32.findings} == {
        "binary.hardening.no_dynamic_base",
        "binary.hardening.no_nx",
        "binary.hardening.no_cfg",
        "binary.hardening.unsigned",
    }


def test_macho_fat_mixed_slices_use_per_slice_locations() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    slices = [
        _macho_slice(index=0, arch="x86_64", pie=False, signed=False, hardened_runtime=False),
        _macho_slice(index=1, arch="arm64", pie=True, signed=True, hardened_runtime=True),
    ]
    out = BinaryNative().run(_ctx(SandboxResult(0, _ok_payload("macho_fat", slices))), asset)

    assert {(f.location, f.rule_id) for f in out.findings} == {
        ("slice:0:x86_64", "binary.hardening.no_pie"),
        ("slice:0:x86_64", "binary.hardening.unsigned"),
        ("slice:0:x86_64", "binary.hardening.no_hardened_runtime"),
    }


def test_macho_debug_and_dylib() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    debug = BinaryNative().run(
        _ctx(
            SandboxResult(
                0,
                _ok_payload("macho", [_macho_slice(hardened_runtime=False, get_task_allow=True)]),
            )
        ),
        asset,
    )
    assert {f.rule_id for f in debug.findings} == {
        "binary.hardening.no_hardened_runtime",
        "binary.hardening.get_task_allow",
    }

    dylib = BinaryNative().run(
        _ctx(SandboxResult(0, _ok_payload("macho", [_macho_slice(file_type="dylib", pie=False)]))),
        asset,
    )
    assert dylib.findings == ()


def test_apk_and_ipa_are_accepted_with_empty_slices() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    out = BinaryNative().run(_ctx(SandboxResult(0, _ok_payload("apk", []))), asset)
    assert out.findings == ()
    assert out.observations[0].details == {
        "binary": {"format": "apk", "slices": []},
        "components": [],
    }


def test_large_library_list_is_trimmed_to_fit_observation_cap() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    libs = [f"libexample_{i:03d}_" + ("x" * 120) + ".so.1" for i in range(200)]
    out = BinaryNative().run(
        _ctx(SandboxResult(0, _ok_payload("elf", [_elf_slice(libraries=libs)]))), asset
    )
    encoded = json.dumps(out.observations[0].details).encode("utf-8")
    assert len(encoded) <= MAX_ASSET_DETAILS_BYTES
    binary_details = out.observations[0].details["binary"]
    assert isinstance(binary_details, dict)
    slices = binary_details["slices"]
    assert isinstance(slices, list)
    assert isinstance(slices[0], dict)
    assert slices[0]["libraries_truncated"] is True


def test_missing_runtime_or_artifact_raises_scanner_error() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    with pytest.raises(ScannerError, match="not configured"):
        BinaryNative().run(_ctx(with_artifact=False), asset)


@pytest.mark.parametrize(
    ("result", "match"),
    [
        (SandboxResult(None, b"", timed_out=True), "timed out"),
        (SandboxResult(None, b"", output_exceeded=True), "size limit"),
        (SandboxResult(0, b"x" * (1024 * 1024 + 1)), "size limit"),
        (SandboxResult(0, b"not json"), "invalid result"),
        (SandboxResult(0, b'{"a": 1, "a": 2}'), "invalid result"),
        (SandboxResult(0, b'{"version": 1, "status": "ok", "format": "elf"}'), "invalid result"),
        (SandboxResult(0, _ok_payload("elf", [])), "invalid result"),
        (SandboxResult(0, _ok_payload("pe", [_elf_slice()])), "invalid result"),
        (SandboxResult(0, _ok_payload("apk", [_elf_slice()])), "invalid result"),
        (SandboxResult(0, _ok_payload("macho_fat", [_elf_slice()])), "invalid result"),
        (
            SandboxResult(
                3,
                json.dumps(
                    {"version": 1, "status": "rejected", "reason": "corrupt_binary"}
                ).encode(),
            ),
            "rejected.*corrupt_binary",
        ),
        (
            SandboxResult(
                4, json.dumps({"version": 1, "status": "error", "reason": "parse_error"}).encode()
            ),
            "failed.*parse_error",
        ),
        (
            SandboxResult(
                0,
                json.dumps(
                    {"version": 1, "status": "rejected", "reason": "corrupt_binary"}
                ).encode(),
            ),
            "invalid result",
        ),
        (
            SandboxResult(
                3,
                json.dumps({"version": 1, "status": "rejected", "reason": "unknown_code"}).encode(),
            ),
            "invalid result",
        ),
    ],
)
def test_invalid_or_failed_sandbox_results_raise_fixed_scanner_errors(
    result: SandboxResult, match: str
) -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    with pytest.raises(ScannerError, match=match):
        BinaryNative().run(_ctx(result), asset)


def test_multibyte_unicode_rpaths_are_bounded_to_evidence_limit() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    long_unicode_paths = [f"./{i:02d}/" + ("\u4e2d" * 243) for i in range(50)]
    out = BinaryNative().run(
        _ctx(
            SandboxResult(
                0,
                _ok_payload(
                    "elf",
                    [
                        _elf_slice(
                            pie=False,
                            rpath=long_unicode_paths,
                            runpath=long_unicode_paths,
                            unsafe_rpath=long_unicode_paths,
                        )
                    ],
                ),
            )
        ),
        asset,
    )

    by_rule = {f.rule_id: f for f in out.findings}
    assert {"binary.hardening.no_pie", "binary.hardening.unsafe_rpath"} <= set(by_rule)
    rpath_data = by_rule["binary.hardening.unsafe_rpath"].evidence[0].data
    assert (
        len(json.dumps(rpath_data, ensure_ascii=False, allow_nan=False).encode())
        <= MAX_EVIDENCE_BYTES
    )
    assert rpath_data["truncated"] is True
    assert rpath_data["unsafe_rpath"]

    small = BinaryNative().run(
        _ctx(
            SandboxResult(
                0,
                _ok_payload("elf", [_elf_slice(rpath=["/opt/lib"], unsafe_rpath=["."])]),
            )
        ),
        asset,
    )
    assert "truncated" not in small.findings[0].evidence[0].data


def test_component_inventory_and_cve_matching() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    intel = _FakeVulnIntel(
        {
            ("openssl", "openssl", "1.0.2k"): (
                _vuln("CVE-2017-3731", cvss=7.5, in_kev=False, epss=0.4),
                _vuln("CVE-2022-0778", cvss=7.5, in_kev=True, epss=0.8),
            ),
            ("zlib", "zlib", "1.2.11"): (
                _vuln("CVE-2022-37434", cvss=9.8, in_kev=False, epss=0.6),
            ),
        }
    )
    components = [
        {
            "name": "openssl",
            "display_name": "OpenSSL",
            "version": "1.0.2k",
            "source": "embedded_string",
            "evidence": "OpenSSL 1.0.2k  26 Jan 2017",
        },
        {
            "name": "zlib",
            "display_name": "zlib",
            "version": "1.2.11",
            "source": "soname",
            "evidence": "soname:libz.so.1.2.11",
        },
        {
            "name": "curl",
            "display_name": "libcurl",
            "version": None,
            "source": "import",
            "evidence": "import:libcurl.so.4",
        },
    ]
    out = BinaryNative().run(
        _ctx(
            SandboxResult(0, _ok_payload("elf", [_elf_slice()], components=components)), intel=intel
        ),
        asset,
    )

    assert out.observations[0].details["components"] == [
        {
            "name": "OpenSSL",
            "version": "1.0.2k",
            "evidence": "OpenSSL 1.0.2k  26 Jan 2017",
            "source": "embedded_string",
        },
        {
            "name": "zlib",
            "version": "1.2.11",
            "evidence": "soname:libz.so.1.2.11",
            "source": "soname",
        },
        {
            "name": "libcurl",
            "version": None,
            "evidence": "import:libcurl.so.4",
            "source": "import",
        },
    ]
    by_loc = {f.location: f for f in out.findings}
    assert set(by_loc) == {"openssl", "zlib"}

    ssl = by_loc["openssl"]
    assert ssl.rule_id == "binary.components.known_vulnerable"
    assert ssl.confidence is Confidence.MEDIUM
    # High CVSS (7.5) + CISA KEV bumps severity to CRITICAL.
    assert ssl.severity is Severity.CRITICAL
    assert ssl.evidence[0].data["total_cves"] == 2
    assert isinstance(ssl.evidence[0].data["vuln_set_sha256"], str)
    assert ssl.remediation_context["product"] == "OpenSSL"
    assert ssl.remediation_context["version"] == "1.0.2k"

    zlib_f = by_loc["zlib"]
    assert zlib_f.confidence is Confidence.LOW
    assert zlib_f.severity is Severity.CRITICAL


def test_patched_component_version_produces_zero_findings() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    components = [
        {
            "name": "openssl",
            "display_name": "OpenSSL",
            "version": "3.0.15",
            "source": "embedded_string",
            "evidence": "OpenSSL 3.0.15",
        }
    ]
    out = BinaryNative().run(
        _ctx(
            SandboxResult(0, _ok_payload("elf", [_elf_slice()], components=components)),
            intel=_FakeVulnIntel({}),
        ),
        asset,
    )
    assert out.findings == ()
    assert len(out.observations[0].details["components"]) == 1  # type: ignore[arg-type]


def test_oversized_component_list_is_trimmed_to_observation_cap() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    components = [
        {
            "name": f"comp_{i}",
            "display_name": f"Component {i}",
            "version": "1.2.3",
            "source": "embedded_string",
            "evidence": f"comp_{i} " + ("x" * 115),
        }
        for i in range(100)
    ]
    out = BinaryNative().run(
        _ctx(SandboxResult(0, _ok_payload("elf", [_elf_slice()], components=components))),
        asset,
    )
    encoded = json.dumps(out.observations[0].details, ensure_ascii=False, allow_nan=False).encode()
    assert len(encoded) <= MAX_ASSET_DETAILS_BYTES
    binary_details = out.observations[0].details["binary"]
    assert isinstance(binary_details, dict)
    assert binary_details["components_truncated"] is True


def test_multiple_versions_for_same_component_are_ordered_deterministically() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    intel = _FakeVulnIntel(
        {
            ("openssl", "openssl", "1.0.2k"): (_vuln("CVE-2017-3731"),),
            ("openssl", "openssl", "1.1.1w"): (_vuln("CVE-2023-5678"),),
        }
    )
    soname_first = [
        {
            "name": "openssl",
            "display_name": "OpenSSL",
            "version": "1.1.1w",
            "source": "soname",
            "evidence": "soname:libssl.so.1.1.1w",
        },
        {
            "name": "openssl",
            "display_name": "OpenSSL",
            "version": "1.0.2k",
            "source": "embedded_string",
            "evidence": "OpenSSL 1.0.2k",
        },
    ]
    out_a = BinaryNative().run(
        _ctx(
            SandboxResult(0, _ok_payload("elf", [_elf_slice()], components=soname_first)),
            intel=intel,
        ),
        asset,
    )
    out_b = BinaryNative().run(
        _ctx(
            SandboxResult(
                0, _ok_payload("elf", [_elf_slice()], components=list(reversed(soname_first)))
            ),
            intel=intel,
        ),
        asset,
    )
    assert out_a.findings == out_b.findings
    assert out_a.findings[0].confidence is Confidence.MEDIUM
    assert out_a.findings[0].evidence[0].data["versions"] == ["1.0.2k", "1.1.1w"]


def test_binary_native_maps_input_too_large_rejection_to_scanner_error() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    payload = json.dumps({"version": 1, "status": "rejected", "reason": "input_too_large"}).encode()

    with pytest.raises(ScannerError, match=r"input_too_large"):
        BinaryNative().run(_ctx(SandboxResult(3, payload)), asset)


def test_binary_native_maps_ratio_cap_rejection_to_scanner_error() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    payload = json.dumps({"version": 1, "status": "rejected", "reason": "ratio_cap"}).encode()

    with pytest.raises(ScannerError, match=r"ratio_cap"):
        BinaryNative().run(_ctx(SandboxResult(3, payload)), asset)


def test_binary_native_analyzes_apk_native_libraries_per_abi() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    arm_slice = {
        **_elf_slice(
            file_type="shared_library",
            pie=None,
            nx=False,
            relro="none",
            stack_canary=False,
            fortify=False,
        ),
        "index": 0,
        "arch": "arm64",
        "abi": "arm64-v8a",
        "path": "lib/arm64-v8a/libunhardened.so",
    }
    x86_slice = {
        **_elf_slice(file_type="shared_library", pie=None),
        "index": 1,
        "arch": "x86_64",
        "abi": "x86_64",
        "path": "lib/x86_64/libhardened.so",
    }

    output = BinaryNative().run(
        _ctx(SandboxResult(0, _ok_payload("apk", [arm_slice, x86_slice]))), asset
    )

    assert {(f.rule_id, f.location) for f in output.findings} == {
        ("binary.hardening.no_nx", "lib/arm64-v8a/libunhardened.so"),
        ("binary.hardening.no_relro", "lib/arm64-v8a/libunhardened.so"),
        ("binary.hardening.no_stack_canary", "lib/arm64-v8a/libunhardened.so"),
        ("binary.hardening.no_fortify", "lib/arm64-v8a/libunhardened.so"),
    }
    for finding in output.findings:
        assert finding.evidence[0].data["abi"] == "arm64-v8a"
        assert finding.evidence[0].data["path"] == "lib/arm64-v8a/libunhardened.so"
    binary_details = output.observations[0].details["binary"]
    assert isinstance(binary_details, dict)
    slices = binary_details["slices"]
    assert isinstance(slices, list)
    assert len(slices) == 2
    assert slices[0]["abi"] == "arm64-v8a"  # type: ignore[index]


def test_binary_native_rejects_apk_slice_without_abi_or_path_and_fat_macho_over_16() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    bad_apk = _ok_payload("apk", [_elf_slice(file_type="shared_library", pie=None)])
    with pytest.raises(ScannerError, match="invalid result"):
        BinaryNative().run(_ctx(SandboxResult(0, bad_apk)), asset)

    macho_slice = {
        "index": 0,
        "format": "macho",
        "arch": "arm64",
        "bitness": 64,
        "endianness": "little",
        "file_type": "executable",
        "soname": None,
        "libraries": [],
        "libraries_truncated": False,
        "stripped": True,
        "signed": True,
        "hardening": {
            "pie": True,
            "signed": True,
            "hardened_runtime": True,
            "get_task_allow": False,
        },
    }
    too_many_macho = [{**macho_slice, "index": i} for i in range(17)]
    with pytest.raises(ScannerError, match="invalid result"):
        BinaryNative().run(_ctx(SandboxResult(0, _ok_payload("macho_fat", too_many_macho))), asset)


def test_binary_native_analyzes_ipa_slices_skips_macos_rules_and_matches_framework_cves() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    main_slice = {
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
            "get_task_allow": True,
            "crypt_id": 0,
        },
    }
    fat_fw_x86 = {
        **main_slice,
        "index": 1,
        "arch": "x86_64",
        "file_type": "dylib",
        "path": "Payload/VulnApp.app/Frameworks/OpenSSL.framework/OpenSSL",
        "signed": False,
        "hardening": {
            "pie": None,
            "signed": False,
            "hardened_runtime": False,
            "get_task_allow": False,
            "crypt_id": 0,
        },
    }
    fat_fw_arm = {
        **fat_fw_x86,
        "index": 2,
        "arch": "arm64",
        "signed": True,
        "hardening": {**fat_fw_x86["hardening"], "signed": True},
    }
    components = [
        {
            "name": "openssl",
            "display_name": "OpenSSL",
            "version": "1.0.2k",
            "source": "framework_plist",
            "evidence": "Frameworks/OpenSSL.framework/Info.plist",
        }
    ]
    intel = _FakeVulnIntel({("openssl", "openssl", "1.0.2k"): (_vuln("CVE-2022-0778"),)})

    output = BinaryNative().run(
        _ctx(
            SandboxResult(
                0, _ok_payload("ipa", [main_slice, fat_fw_x86, fat_fw_arm], components=components)
            ),
            intel=intel,
        ),
        asset,
    )

    assert {(f.rule_id, f.location) for f in output.findings} == {
        ("binary.hardening.no_pie", "Payload/VulnApp.app/VulnApp"),
        ("binary.hardening.unsigned", "Payload/VulnApp.app/VulnApp"),
        (
            "binary.hardening.unsigned",
            "Payload/VulnApp.app/Frameworks/OpenSSL.framework/OpenSSL:x86_64",
        ),
        ("binary.components.known_vulnerable", "openssl"),
    }
    cve_finding = next(
        f for f in output.findings if f.rule_id == "binary.components.known_vulnerable"
    )
    assert cve_finding.confidence is Confidence.MEDIUM


def test_binary_native_disambiguates_duplicate_ipa_path_arch_slices() -> None:
    asset = AssetRef(type=AssetType.BINARY, value=SHA256_VAL)
    base_slice = {
        "format": "macho",
        "arch": "arm64",
        "bitness": 64,
        "endianness": "little",
        "file_type": "dylib",
        "path": "Payload/Demo.app/Frameworks/Lib.framework/Lib",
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
    }
    arm64 = {**base_slice, "index": 0}
    arm64e = {**base_slice, "index": 1}

    output = BinaryNative().run(
        _ctx(SandboxResult(0, _ok_payload("ipa", [arm64, arm64e]))),
        asset,
    )
    assert {(f.rule_id, f.location) for f in output.findings} == {
        ("binary.hardening.unsigned", "Payload/Demo.app/Frameworks/Lib.framework/Lib:0:arm64"),
        ("binary.hardening.unsigned", "Payload/Demo.app/Frameworks/Lib.framework/Lib:1:arm64"),
    }

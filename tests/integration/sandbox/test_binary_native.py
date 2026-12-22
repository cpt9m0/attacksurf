"""Real-container tests for the `binary-native` analyzer image (#102).

Run locally with `SANDBOX_ALLOW_RUNC=true make sandbox-test`, and in CI under `runsc`.
"""

import functools
import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Iterator
from datetime import UTC, date, datetime
from pathlib import Path, PurePosixPath
from uuid import UUID, uuid4

import pytest

from attacksurf.config import SandboxLauncherSettings, SandboxProxySettings
from attacksurf.domain.assets import AssetType
from attacksurf.domain.findings import Confidence
from attacksurf.domain.net import ScannerRuntime
from attacksurf.domain.scanners import AssetRef, ScanContext, ScannerError
from attacksurf.domain.vulnintel import ProductVulnerability
from attacksurf.infra.sandbox import LauncherSandboxRunner
from attacksurf.sandbox_launcher.catalog import CATALOG, load_catalog
from attacksurf.sandbox_launcher.proxy import ProxyClient
from attacksurf.sandbox_launcher.runner import run_sandbox
from attacksurf.sandbox_launcher.server import make_server as make_launcher
from attacksurf.sandbox_proxy.policy import SandboxPolicy, load_images
from attacksurf.sandbox_proxy.server import make_server as make_proxy
from attacksurf.scanners.binary.native import BinaryNative
from tests.binary_fixtures import CORPUS
from tests.docker_fakes import serving
from tests.integration.sandbox.conftest import WALL_TIME_SECONDS, docker
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

ROOT = Path(__file__).resolve().parents[3]
NATIVE_FIXTURES = ROOT / "tests" / "fixtures" / "binary_native"
ANDROID_FIXTURES = ROOT / "tests" / "fixtures" / "binary_android"
IOS_FIXTURES = ROOT / "tests" / "fixtures" / "binary_ios"

pytestmark = [
    pytest.mark.sandbox_runtime,
    pytest.mark.skipif(
        os.environ.get("RUN_SANDBOX_TESTS") != "1",
        reason="needs Docker: RUN_SANDBOX_TESTS=1 (make sandbox-test)",
    ),
]


@pytest.fixture(scope="module")
def binary_native_image_id() -> str:
    image = os.environ.get("SANDBOX_BINARY_NATIVE_IMAGE")
    if not image:
        script = [str(ROOT / "scripts" / "build-sandbox-images.sh"), "binary-native"]
        built = subprocess.run(script, capture_output=True, text=True, check=False)  # noqa: S603
        if built.returncode != 0:
            pytest.fail(f"building the binary-native image failed:\n{built.stderr[-4000:]}")
        image = built.stdout.split()[-1]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        pytest.fail("the binary-native image ID is not a sha256 digest")
    return image


@pytest.fixture(autouse=True)
def no_binary_native_container_survives(binary_native_image_id: str) -> Iterator[None]:
    yield
    left = docker("ps", "-aq", "--filter", f"ancestor={binary_native_image_id}").split()
    if left:
        docker("rm", "--force", *left)
        pytest.fail(f"binary-native containers were left behind (now removed): {left}")


@pytest.fixture(scope="module")
def binary_stage_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("binary-artifacts").resolve()
    root.chmod(0o755)
    return root


@pytest.fixture(scope="module")
def binary_runner(
    binary_native_image_id: str,
    binary_stage_root: Path,
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[LauncherSandboxRunner]:
    lock = tmp_path_factory.mktemp("binary-lock") / "sandbox-images.lock"
    lock.write_text(json.dumps({"binary-native": binary_native_image_id}))
    settings = SandboxProxySettings()
    images, osv_image = load_images(lock)
    policy = SandboxPolicy(
        images=images,
        runtimes=settings.allowed_runtimes,
        artifact_root=PurePosixPath(binary_stage_root),
        osv_image=osv_image,
    )
    with serving(make_proxy("127.0.0.1", 0, policy, settings.sandbox_docker_socket)) as proxy_srv:
        proxy_client = ProxyClient("127.0.0.1", proxy_srv.server_address[1])
        runtime = (
            "runsc"
            if "runsc" in proxy_client.runtimes()
            else ("runc" if SandboxLauncherSettings().sandbox_allow_runc else "")
        )
        if not runtime:
            pytest.fail("no permitted runtime: install runsc, or set SANDBOX_ALLOW_RUNC=true")
        launcher = make_launcher(
            "127.0.0.1",
            0,
            catalog=load_catalog(lock, CATALOG),
            artifact_root=binary_stage_root,
            run=functools.partial(
                run_sandbox, proxy_client, runtime=runtime, wall_time=WALL_TIME_SECONDS
            ),
            max_concurrent_runs=2,
        )
        with serving(launcher):
            yield LauncherSandboxRunner(
                f"http://127.0.0.1:{launcher.server_address[1]}", timeout_seconds=120
            )


@pytest.fixture
def stage_bytes(binary_stage_root: Path) -> Callable[[bytes], UUID]:
    def _stage(data: bytes) -> UUID:
        artifact_id = uuid4()
        artifact_dir = binary_stage_root / str(artifact_id)
        artifact_dir.mkdir(mode=0o755)
        artifact_dir.chmod(0o755)
        target = artifact_dir / "artifact"
        target.write_bytes(data)
        target.chmod(0o644)
        return artifact_id

    return _stage


def _scan_bytes(
    binary_runner: LauncherSandboxRunner, stage_bytes: Callable[[bytes], UUID], data: bytes
) -> tuple[set[tuple[str, str]], dict[str, object]]:
    artifact_id = stage_bytes(data)
    asset = AssetRef(type=AssetType.BINARY, value="sha256:" + "a" * 64)
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=asset,
        profile="binary_static",
        runtime=ScannerRuntime(dns=StubDns(), http=StubHttp(), sandbox=binary_runner),  # type: ignore[arg-type]
        artifact_id=artifact_id,
    )
    output = BinaryNative().run(ctx, asset)
    return {(f.rule_id, f.location) for f in output.findings}, dict(output.observations[0].details)


@pytest.mark.parametrize(
    ("fixture_name", "expected_findings"),
    [
        ("elf_hardened", set()),
        (
            "elf_unhardened",
            {
                ("binary.hardening.no_pie", ""),
                ("binary.hardening.no_nx", ""),
                ("binary.hardening.no_relro", ""),
                ("binary.hardening.no_stack_canary", ""),
                ("binary.hardening.no_fortify", ""),
                ("binary.hardening.unsafe_rpath", ""),
            },
        ),
        ("elf_partial_relro", {("binary.hardening.partial_relro", "")}),
        ("pe64_hardened.exe", set()),
        (
            "pe64_unhardened.exe",
            {
                ("binary.hardening.no_dynamic_base", ""),
                ("binary.hardening.no_high_entropy_va", ""),
                ("binary.hardening.no_nx", ""),
                ("binary.hardening.no_cfg", ""),
                ("binary.hardening.unsigned", ""),
            },
        ),
        (
            "pe32_unhardened.exe",
            {
                ("binary.hardening.no_dynamic_base", ""),
                ("binary.hardening.no_nx", ""),
                ("binary.hardening.no_cfg", ""),
                ("binary.hardening.unsigned", ""),
            },
        ),
        ("macho64_hardened", set()),
        (
            "macho64_unhardened",
            {
                ("binary.hardening.no_pie", ""),
                ("binary.hardening.unsigned", ""),
                ("binary.hardening.no_hardened_runtime", ""),
            },
        ),
        (
            "macho64_signed_debug",
            {
                ("binary.hardening.no_hardened_runtime", ""),
                ("binary.hardening.get_task_allow", ""),
            },
        ),
        (
            "macho_fat_mixed",
            {
                ("binary.hardening.no_pie", "slice:0:x86_64"),
                ("binary.hardening.unsigned", "slice:0:x86_64"),
                ("binary.hardening.no_hardened_runtime", "slice:0:x86_64"),
            },
        ),
    ],
)
def test_committed_native_fixtures_produce_expected_hardening_matrix_in_sandbox(
    binary_runner: LauncherSandboxRunner,
    stage_bytes: Callable[[bytes], UUID],
    fixture_name: str,
    expected_findings: set[tuple[str, str]],
) -> None:
    findings, details = _scan_bytes(
        binary_runner, stage_bytes, (NATIVE_FIXTURES / fixture_name).read_bytes()
    )
    assert findings == expected_findings
    assert "binary" in details


@pytest.mark.parametrize("pkg_name", ["app.apk", "app.ipa"])
def test_apk_and_ipa_return_clean_empty_slice_metadata(
    binary_runner: LauncherSandboxRunner,
    stage_bytes: Callable[[bytes], UUID],
    pkg_name: str,
) -> None:
    findings, details = _scan_bytes(binary_runner, stage_bytes, CORPUS[pkg_name])
    assert findings == set()
    assert details["binary"] == {"format": pkg_name.rsplit(".", maxsplit=1)[-1], "slices": []}


def test_text_file_is_rejected_by_binary_native_sandbox(
    binary_runner: LauncherSandboxRunner,
    stage_bytes: Callable[[bytes], UUID],
) -> None:
    with pytest.raises(ScannerError, match="unsupported_format"):
        _scan_bytes(binary_runner, stage_bytes, CORPUS["text.txt"])


def test_apk_native_libraries_are_analyzed_per_abi_in_sandbox(
    binary_runner: LauncherSandboxRunner,
    stage_bytes: Callable[[bytes], UUID],
) -> None:
    vuln_findings, vuln_details = _scan_bytes(
        binary_runner, stage_bytes, (ANDROID_FIXTURES / "apk_vulnerable.apk").read_bytes()
    )
    assert vuln_findings == {
        ("binary.hardening.no_nx", "lib/arm64-v8a/libunhardened.so"),
        ("binary.hardening.no_relro", "lib/arm64-v8a/libunhardened.so"),
        ("binary.hardening.no_stack_canary", "lib/arm64-v8a/libunhardened.so"),
        ("binary.hardening.no_fortify", "lib/arm64-v8a/libunhardened.so"),
        ("binary.hardening.unsafe_rpath", "lib/arm64-v8a/libunhardened.so"),
    }
    binary_meta = vuln_details["binary"]
    assert isinstance(binary_meta, dict)
    assert [sl["path"] for sl in binary_meta["slices"]] == [  # type: ignore[index]
        "lib/arm64-v8a/libunhardened.so",
        "lib/x86_64/libhardened.so",
    ]

    hardened_findings, hardened_details = _scan_bytes(
        binary_runner, stage_bytes, (ANDROID_FIXTURES / "apk_hardened.apk").read_bytes()
    )
    assert hardened_findings == set()
    hardened_meta = hardened_details["binary"]
    assert isinstance(hardened_meta, dict)
    assert [sl["path"] for sl in hardened_meta["slices"]] == ["lib/arm64-v8a/libhardened.so"]  # type: ignore[index]


def test_ipa_binaries_and_framework_versions_are_analyzed_in_sandbox(
    binary_runner: LauncherSandboxRunner,
    stage_bytes: Callable[[bytes], UUID],
) -> None:
    vuln_findings, vuln_details = _scan_bytes(
        binary_runner, stage_bytes, (IOS_FIXTURES / "ipa_vulnerable.ipa").read_bytes()
    )
    assert vuln_findings == {
        ("binary.hardening.no_pie", "Payload/VulnApp.app/VulnApp"),
        ("binary.hardening.unsigned", "Payload/VulnApp.app/VulnApp"),
        ("binary.hardening.unsigned", "Payload/VulnApp.app/Frameworks/OpenSSL.framework/OpenSSL"),
    }
    components = vuln_details["components"]
    assert isinstance(components, list)
    assert {(c["name"], c["version"], c["source"]) for c in components} == {  # type: ignore[index]
        ("OpenSSL", "1.0.2k", "framework_plist"),
        ("AcmeKit", "2.4.0", "framework_plist"),
    }

    hardened_findings, hardened_details = _scan_bytes(
        binary_runner, stage_bytes, (IOS_FIXTURES / "ipa_hardened.ipa").read_bytes()
    )
    assert hardened_findings == set()
    binary_meta = hardened_details["binary"]
    assert isinstance(binary_meta, dict)
    assert [sl["path"] for sl in binary_meta["slices"]] == [  # type: ignore[index]
        "Payload/SafeApp.app/SafeApp",
        "Payload/SafeApp.app/Frameworks/AcmeKit.framework/AcmeKit",
    ]


def test_elf_with_unsafe_rpath_past_50_entries_is_flagged_in_sandbox(
    binary_runner: LauncherSandboxRunner,
    stage_bytes: Callable[[bytes], UUID],
    tmp_path: Path,
) -> None:
    gcc = shutil.which("gcc")
    if gcc is None:
        pytest.skip("gcc not available")
    out_bin = tmp_path / "elf_many_rpaths"
    rpath_arg = ":".join([*[f"/opt/lib{i}" for i in range(55)], "/tmp/evil"])  # noqa: S108
    compiled = subprocess.run(  # noqa: S603
        [
            gcc,
            str(NATIVE_FIXTURES / "sample.c"),
            f"-Wl,--disable-new-dtags,-rpath,{rpath_arg}",
            "-o",
            str(out_bin),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if compiled.returncode != 0:
        pytest.fail(f"gcc failed:\n{compiled.stderr}")

    findings, details = _scan_bytes(binary_runner, stage_bytes, out_bin.read_bytes())

    assert ("binary.hardening.unsafe_rpath", "") in findings
    slice_info = details["binary"]["slices"][0]  # type: ignore[index]
    assert len(slice_info["hardening"]["rpath"]) == 50
    assert slice_info["hardening"]["unsafe_rpath"] == ["/tmp/evil"]  # noqa: S108


def test_elf_with_duplicate_separator_unsafe_rpath_is_flagged_in_sandbox(
    binary_runner: LauncherSandboxRunner,
    stage_bytes: Callable[[bytes], UUID],
    tmp_path: Path,
) -> None:
    gcc = shutil.which("gcc")
    if gcc is None:
        pytest.skip("gcc not available")
    out_bin = tmp_path / "elf_slash_rpath"
    compiled = subprocess.run(  # noqa: S603
        [
            gcc,
            str(NATIVE_FIXTURES / "sample.c"),
            "-Wl,--disable-new-dtags,-rpath,/var//tmp",
            "-o",
            str(out_bin),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if compiled.returncode != 0:
        pytest.fail(f"gcc failed:\n{compiled.stderr}")

    findings, details = _scan_bytes(binary_runner, stage_bytes, out_bin.read_bytes())

    assert ("binary.hardening.unsafe_rpath", "") in findings
    slice_info = details["binary"]["slices"][0]  # type: ignore[index]
    assert slice_info["hardening"]["unsafe_rpath"] == ["/var//tmp"]


class _RecordedVulnIntel:
    def __init__(
        self, catalog: dict[tuple[str, str, str], tuple[ProductVulnerability, ...]]
    ) -> None:
        self._catalog = catalog

    def match_product(
        self, vendor: str, product: str, version: str
    ) -> tuple[ProductVulnerability, ...]:
        return self._catalog.get((vendor, product, version), ())

    def lookup_cves(self, cve_ids: object) -> dict[str, ProductVulnerability]:
        del cve_ids
        return {}


def test_openssl_fixture_extracts_components_and_flags_cves_in_sandbox(
    binary_runner: LauncherSandboxRunner,
    stage_bytes: Callable[[bytes], UUID],
) -> None:
    artifact_id = stage_bytes((NATIVE_FIXTURES / "elf_openssl_1_0_2k").read_bytes())
    asset = AssetRef(type=AssetType.BINARY, value="sha256:" + "b" * 64)
    intel = _RecordedVulnIntel(
        {
            ("openssl", "openssl", "1.0.2k"): (
                ProductVulnerability(
                    cve_id="CVE-2017-3735",
                    description="Malformed X.509 IPAddressFamily in OpenSSL 1.0.2k.",
                    published_at=datetime(2017, 8, 28, tzinfo=UTC),
                    cvss_v3_score=5.3,
                    cvss_v3_vector=None,
                    cvss_v4_score=None,
                    cvss_v4_vector=None,
                    in_kev=False,
                    kev_date_added=None,
                    epss_score=0.25,
                    epss_percentile=0.8,
                ),
                ProductVulnerability(
                    cve_id="CVE-2022-0778",
                    description="Infinite loop in BN_mod_sqrt().",
                    published_at=datetime(2022, 3, 15, tzinfo=UTC),
                    cvss_v3_score=7.5,
                    cvss_v3_vector=None,
                    cvss_v4_score=None,
                    cvss_v4_vector=None,
                    in_kev=True,
                    kev_date_added=date(2022, 3, 25),
                    epss_score=0.85,
                    epss_percentile=0.97,
                ),
            )
        }
    )
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=asset,
        profile="binary_static",
        runtime=ScannerRuntime(
            dns=StubDns(),  # type: ignore[arg-type]
            http=StubHttp(),  # type: ignore[arg-type]
            sandbox=binary_runner,
            vuln_intel=intel,
        ),
        artifact_id=artifact_id,
    )

    output = BinaryNative().run(ctx, asset)

    components = output.observations[0].details["components"]
    assert isinstance(components, list)
    assert any(
        isinstance(c, dict)
        and c.get("name") == "OpenSSL"
        and c.get("version") == "1.0.2k"
        and c.get("source") == "embedded_string"
        for c in components
    )
    assert any(
        isinstance(c, dict) and c.get("name") == "zlib" and c.get("version") == "1.2.11"
        for c in components
    )

    vuln_findings = [
        f for f in output.findings if f.rule_id == "binary.components.known_vulnerable"
    ]
    assert len(vuln_findings) == 1
    finding = vuln_findings[0]
    assert finding.location == "openssl"
    assert finding.confidence is Confidence.MEDIUM
    cves = finding.evidence[0].data["cves"]
    assert isinstance(cves, list)
    assert {str(c["cve_id"]) for c in cves if isinstance(c, dict)} == {
        "CVE-2022-0778",
        "CVE-2017-3735",
    }

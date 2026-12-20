"""Real-container tests for the `binary-ios` analyzer inside `binary-native` (#107).

Run locally with `SANDBOX_ALLOW_RUNC=true make sandbox-test`, and in CI under `runsc`.
"""

import functools
import json
import os
import re
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path, PurePosixPath
from uuid import UUID, uuid4

import pytest

from attacksurf.config import SandboxLauncherSettings, SandboxProxySettings
from attacksurf.domain.assets import AssetType
from attacksurf.domain.net import ScannerRuntime
from attacksurf.domain.scanners import AssetRef, ScanContext, ScannerError
from attacksurf.infra.sandbox import LauncherSandboxRunner
from attacksurf.sandbox_launcher.catalog import CATALOG, load_catalog
from attacksurf.sandbox_launcher.proxy import ProxyClient
from attacksurf.sandbox_launcher.runner import run_sandbox
from attacksurf.sandbox_launcher.server import make_server as make_launcher
from attacksurf.sandbox_proxy.policy import SandboxPolicy, load_images
from attacksurf.sandbox_proxy.server import make_server as make_proxy
from attacksurf.scanners.binary.ios import BinaryIos
from tests.binary_fixtures import CORPUS
from tests.docker_fakes import serving
from tests.integration.sandbox.conftest import WALL_TIME_SECONDS, docker
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

ROOT = Path(__file__).resolve().parents[3]
IOS_FIXTURES = ROOT / "tests" / "fixtures" / "binary_ios"
ANDROID_FIXTURES = ROOT / "tests" / "fixtures" / "binary_android"
NATIVE_FIXTURES = ROOT / "tests" / "fixtures" / "binary_native"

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
def no_binary_ios_container_survives(binary_native_image_id: str) -> Iterator[None]:
    yield
    left = docker("ps", "-aq", "--filter", f"ancestor={binary_native_image_id}").split()
    if left:
        docker("rm", "--force", *left)
        pytest.fail(f"binary-ios containers were left behind (now removed): {left}")


@pytest.fixture(scope="module")
def ios_stage_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("ios-artifacts").resolve()
    root.chmod(0o755)
    return root


@pytest.fixture(scope="module")
def ios_runner(
    binary_native_image_id: str,
    ios_stage_root: Path,
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[LauncherSandboxRunner]:
    lock = tmp_path_factory.mktemp("ios-lock") / "sandbox-images.lock"
    lock.write_text(json.dumps({"binary-native": binary_native_image_id}))
    settings = SandboxProxySettings()
    images, osv_image = load_images(lock)
    policy = SandboxPolicy(
        images=images,
        runtimes=settings.allowed_runtimes,
        artifact_root=PurePosixPath(ios_stage_root),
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
            artifact_root=ios_stage_root,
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
def stage_bytes(ios_stage_root: Path) -> Callable[[bytes], UUID]:
    def _stage(data: bytes) -> UUID:
        artifact_id = uuid4()
        artifact_dir = ios_stage_root / str(artifact_id)
        artifact_dir.mkdir(mode=0o755)
        artifact_dir.chmod(0o755)
        target = artifact_dir / "artifact"
        target.write_bytes(data)
        target.chmod(0o644)
        return artifact_id

    return _stage


def _scan_ipa(ios_runner: LauncherSandboxRunner, stage_bytes: Callable[[bytes], UUID], data: bytes):
    artifact_id = stage_bytes(data)
    asset = AssetRef(type=AssetType.BINARY, value="sha256:" + "a" * 64)
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=asset,
        profile="binary_static",
        runtime=ScannerRuntime(dns=StubDns(), http=StubHttp(), sandbox=ios_runner),  # type: ignore[arg-type]
        artifact_id=artifact_id,
    )
    return BinaryIos().run(ctx, asset)


def test_vulnerable_hardened_and_encrypted_ipas_in_sandbox(
    ios_runner: LauncherSandboxRunner, stage_bytes: Callable[[bytes], UUID]
) -> None:
    vuln = _scan_ipa(ios_runner, stage_bytes, (IOS_FIXTURES / "ipa_vulnerable.ipa").read_bytes())
    assert {f.rule_id for f in vuln.findings} == {
        "binary.ios.ats_disabled",
        "binary.ios.ats_exceptions",
        "binary.ios.get_task_allow",
        "binary.ios.url_schemes",
    }
    assert vuln.static_references is not None
    assert {(r.host, r.scheme) for r in vuln.static_references} == {
        ("app.acme.example", "https"),
        ("thirdparty.org", "https"),
    }

    hardened = _scan_ipa(ios_runner, stage_bytes, (IOS_FIXTURES / "ipa_hardened.ipa").read_bytes())
    assert hardened.findings == ()

    encrypted = _scan_ipa(
        ios_runner, stage_bytes, (IOS_FIXTURES / "ipa_encrypted.ipa").read_bytes()
    )
    assert {f.rule_id for f in encrypted.findings} == {
        "binary.ios.encrypted_binary",
        "binary.ios.get_task_allow",
    }
    assert encrypted.static_references is not None
    assert {(r.host, r.scheme) for r in encrypted.static_references} == {
        ("secure.acme.example", "https")
    }


def test_non_ipa_formats_pass_cleanly_and_invalid_inputs_reject_in_sandbox(
    ios_runner: LauncherSandboxRunner, stage_bytes: Callable[[bytes], UUID]
) -> None:
    assert (
        _scan_ipa(
            ios_runner, stage_bytes, (ANDROID_FIXTURES / "apk_hardened.apk").read_bytes()
        ).findings
        == ()
    )
    assert (
        _scan_ipa(ios_runner, stage_bytes, (NATIVE_FIXTURES / "elf_hardened").read_bytes()).findings
        == ()
    )
    with pytest.raises(ScannerError, match="corrupt_binary"):
        _scan_ipa(ios_runner, stage_bytes, CORPUS["app.ipa"])
    with pytest.raises(ScannerError, match="unsupported_format"):
        _scan_ipa(ios_runner, stage_bytes, CORPUS["text.txt"])

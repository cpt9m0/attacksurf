"""Real-container sandbox tests for `binary-secrets` (`gitleaks` image, #103).

Run locally with `SANDBOX_ALLOW_RUNC=true make sandbox-test`, and in CI under `runsc`.
"""

import functools
import io
import json
import os
import plistlib
import re
import secrets
import struct
import subprocess
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path, PurePosixPath
from uuid import UUID, uuid4

import pytest

from attacksurf.config import SandboxLauncherSettings, SandboxProxySettings
from attacksurf.domain.assets import AssetType
from attacksurf.domain.net import ScannerRuntime
from attacksurf.domain.scanners import AssetRef, ScanContext
from attacksurf.infra.crypto import HmacSecretHasher
from attacksurf.infra.sandbox import LauncherSandboxRunner
from attacksurf.sandbox_launcher.catalog import CATALOG, load_catalog
from attacksurf.sandbox_launcher.proxy import ProxyClient
from attacksurf.sandbox_launcher.runner import run_sandbox
from attacksurf.sandbox_launcher.server import make_server as make_launcher
from attacksurf.sandbox_proxy.policy import SandboxPolicy, load_images
from attacksurf.sandbox_proxy.server import make_server as make_proxy
from attacksurf.scanners.binary.secrets import BinarySecrets
from tests.docker_fakes import serving
from tests.integration.sandbox.conftest import WALL_TIME_SECONDS, docker
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

ROOT = Path(__file__).resolve().parents[3]
_AWS_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

pytestmark = [
    pytest.mark.sandbox_runtime,
    pytest.mark.skipif(
        os.environ.get("RUN_SANDBOX_TESTS") != "1",
        reason="needs Docker: RUN_SANDBOX_TESTS=1 (make sandbox-test)",
    ),
]


@pytest.fixture(scope="module")
def gitleaks_image_id() -> str:
    image = os.environ.get("SANDBOX_GITLEAKS_IMAGE")
    if not image:
        script = [str(ROOT / "scripts" / "build-sandbox-images.sh"), "gitleaks"]
        built = subprocess.run(script, capture_output=True, text=True, check=False)  # noqa: S603
        if built.returncode != 0:
            pytest.fail(f"building the gitleaks image failed:\n{built.stderr[-4000:]}")
        image = built.stdout.split()[-1]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        pytest.fail("the gitleaks image ID is not a sha256 digest")
    return image


@pytest.fixture(autouse=True)
def no_binary_secrets_container_survives(gitleaks_image_id: str) -> Iterator[None]:
    yield
    left = docker("ps", "-aq", "--filter", f"ancestor={gitleaks_image_id}").split()
    if left:
        docker("rm", "--force", *left)
        pytest.fail(f"gitleaks containers were left behind (now removed): {left}")


@pytest.fixture(scope="module")
def binary_secrets_stage_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("binary-secrets-artifacts").resolve()
    root.chmod(0o755)
    return root


@pytest.fixture(scope="module")
def binary_secrets_runner(
    gitleaks_image_id: str,
    binary_secrets_stage_root: Path,
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[LauncherSandboxRunner]:
    lock = tmp_path_factory.mktemp("binary-secrets-lock") / "sandbox-images.lock"
    lock.write_text(json.dumps({"gitleaks": gitleaks_image_id}))
    settings = SandboxProxySettings()
    images, osv_image = load_images(lock)
    policy = SandboxPolicy(
        images=images,
        runtimes=settings.allowed_runtimes,
        artifact_root=PurePosixPath(binary_secrets_stage_root),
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
            artifact_root=binary_secrets_stage_root,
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
def stage_binary(binary_secrets_stage_root: Path) -> Callable[[bytes], UUID]:
    def _stage(data: bytes) -> UUID:
        artifact_id = uuid4()
        artifact_dir = binary_secrets_stage_root / str(artifact_id)
        artifact_dir.mkdir(mode=0o755)
        artifact_dir.chmod(0o755)
        target = artifact_dir / "artifact"
        target.write_bytes(data)
        target.chmod(0o644)
        return artifact_id

    return _stage


def _build_elf_with_rodata(rodata: bytes) -> bytes:
    shstrtab = b"\x00.rodata\x00.shstrtab\x00"
    ehdr_size = 64
    buf = bytearray(ehdr_size)
    ro_off = len(buf)
    buf.extend(rodata)
    shstr_off = len(buf)
    buf.extend(shstrtab)
    shoff = len(buf)
    shdr = struct.Struct("<IIQQQQIIQQ")
    buf.extend(shdr.pack(0, 0, 0, 0, 0, 0, 0, 0, 1, 0))
    buf.extend(shdr.pack(1, 1, 0, 0, ro_off, len(rodata), 0, 0, 1, 0))
    buf.extend(shdr.pack(9, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0))
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        b"\x7fELF\x02\x01\x01" + bytes(9),
        2,
        0x3E,
        1,
        0,
        0,
        shoff,
        0,
        ehdr_size,
        0,
        0,
        shdr.size,
        3,
        2,
    )
    return bytes(buf)


def _build_pe_with_rdata(rdata: bytes) -> bytes:
    lfanew = 0x80
    opt_size = 0xF0
    sec_off = lfanew + 24 + opt_size
    buf = bytearray(sec_off + 40)
    buf[0:2] = b"MZ"
    struct.pack_into("<L", buf, 60, lfanew)
    struct.pack_into("<4sHHIIIHH", buf, lfanew, b"PE\x00\x00", 0x8664, 1, 0, 0, 0, opt_size, 0x22)
    struct.pack_into("<H", buf, lfanew + 24, 0x20B)
    ptr = len(buf)
    buf.extend(rdata)
    struct.pack_into(
        "<8s6I2HI",
        buf,
        sec_off,
        b".rdata\x00\x00",
        len(rdata),
        0x1000,
        len(rdata),
        ptr,
        0,
        0,
        0,
        0,
        0x40000040,
    )
    return bytes(buf)


def _run_scanner(runner: LauncherSandboxRunner, artifact_id: UUID) -> tuple[bytes, object]:
    raw_result = runner.run("binary-secrets", artifact_id)
    assert raw_result.exit_code == 0
    asset = AssetRef(type=AssetType.BINARY, value="sha256:" + "a" * 64)
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=asset,
        profile="binary_static",
        runtime=ScannerRuntime(
            dns=StubDns(),  # type: ignore[arg-type]
            http=StubHttp(),  # type: ignore[arg-type]
            sandbox=runner,
            secret_hasher=HmacSecretHasher(b"k" * 32),
        ),
        artifact_id=artifact_id,
    )
    return raw_result.stdout, BinarySecrets().run(ctx, asset)


def test_sandbox_elf_detects_redacted_secret_and_endpoints(
    binary_secrets_runner: LauncherSandboxRunner,
    stage_binary: Callable[[bytes], UUID],
) -> None:
    raw_key = "AKIA" + "".join(secrets.choice(_AWS_ALPHABET) for _ in range(16))
    elf = _build_elf_with_rodata(
        (
            f'AWS_ACCESS_KEY_ID="{raw_key}"\x00'
            "https://api.acme.com/v1\x00"
            "http://legacy.acme.com:8080/status\x00"
            "http://10.0.0.9/admin\x00"
        ).encode("ascii")
    )
    stdout, output = _run_scanner(binary_secrets_runner, stage_binary(elf))
    assert raw_key.encode("utf-8") not in stdout

    by_rule = {f.rule_id: f for f in output.findings}  # type: ignore[attr-defined]
    assert "binary.secrets.aws_access_key" in by_rule
    assert by_rule["binary.secrets.aws_access_key"].evidence[0].data["preview"] == (
        f"{raw_key[:4]}…{raw_key[-4:]}"
    )
    assert "binary.references.internal_host" in by_rule
    assert "binary.network.cleartext_endpoint" in by_rule
    assert {(r.host, r.scheme, r.port) for r in output.static_references} == {  # type: ignore[attr-defined]
        ("api.acme.com", "https", None),
        ("legacy.acme.com", "http", 8080),
        ("10.0.0.9", "http", None),
    }


def test_sandbox_pe_utf16le_detects_redacted_secret(
    binary_secrets_runner: LauncherSandboxRunner,
    stage_binary: Callable[[bytes], UUID],
) -> None:
    raw_key = "AKIA" + "".join(secrets.choice(_AWS_ALPHABET) for _ in range(16))
    pe = _build_pe_with_rdata((f"key={raw_key}\x00https://win.acme.com\x00").encode("utf-16-le"))
    stdout, output = _run_scanner(binary_secrets_runner, stage_binary(pe))
    assert raw_key.encode("utf-8") not in stdout
    finding = next(f for f in output.findings if f.rule_id == "binary.secrets.aws_access_key")  # type: ignore[attr-defined]
    assert finding.evidence[0].data["occurrences"] == [{"source": ".rdata", "encoding": "utf-16le"}]


def test_sandbox_apk_and_ipa_detect_secrets_and_endpoints(
    binary_secrets_runner: LauncherSandboxRunner,
    stage_binary: Callable[[bytes], UUID],
) -> None:
    raw_key = "AKIA" + "".join(secrets.choice(_AWS_ALPHABET) for _ in range(16))
    apk_buf = io.BytesIO()
    with zipfile.ZipFile(apk_buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
        zf.writestr(
            "res/values/strings.xml",
            f'<resources><string name="aws_key">{raw_key}</string>'
            '<string name="api">https://mobile.acme.com</string></resources>',
        )
    stdout_apk, out_apk = _run_scanner(binary_secrets_runner, stage_binary(apk_buf.getvalue()))
    assert raw_key.encode("utf-8") not in stdout_apk
    assert any(f.rule_id == "binary.secrets.aws_access_key" for f in out_apk.findings)  # type: ignore[attr-defined]
    assert [r.host for r in out_apk.static_references] == ["mobile.acme.com"]  # type: ignore[attr-defined]

    ipa_buf = io.BytesIO()
    plist_bytes = plistlib.dumps(
        {"Key": raw_key, "API": "http://ios.acme.com/api"}, fmt=plistlib.FMT_XML
    )
    with zipfile.ZipFile(ipa_buf, "w") as zf:
        zf.writestr("Payload/Demo.app/Info.plist", plist_bytes)
    stdout_ipa, out_ipa = _run_scanner(binary_secrets_runner, stage_binary(ipa_buf.getvalue()))
    assert raw_key.encode("utf-8") not in stdout_ipa
    assert any(f.rule_id == "binary.secrets.aws_access_key" for f in out_ipa.findings)  # type: ignore[attr-defined]
    assert any(f.rule_id == "binary.network.cleartext_endpoint" for f in out_ipa.findings)  # type: ignore[attr-defined]

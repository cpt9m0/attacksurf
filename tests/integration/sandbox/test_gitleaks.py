"""Real-container tests for the `gitleaks` analyzer image (#212, ADR 0035).

Run locally with `SANDBOX_ALLOW_RUNC=true make sandbox-test`, and in CI under `runsc`.
"""

import functools
import io
import json
import os
import re
import secrets
import subprocess
import tarfile
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path, PurePosixPath
from uuid import UUID, uuid4

import pytest

from attacksurf.config import SandboxLauncherSettings, SandboxProxySettings
from attacksurf.domain.assets import AssetType
from attacksurf.domain.findings import Severity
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
from attacksurf.scanners.code.secrets import CodeSecrets
from attacksurf.scanners.code.secrets_output import parse_secrets_output
from tests.archive_fixtures import make_tar, member
from tests.docker_fakes import serving
from tests.git_pack_fixtures import secret_history_pack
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
def no_gitleaks_container_survives(gitleaks_image_id: str) -> Iterator[None]:
    yield
    left = docker("ps", "-aq", "--filter", f"ancestor={gitleaks_image_id}").split()
    if left:
        docker("rm", "--force", *left)
        pytest.fail(f"gitleaks containers were left behind (now removed): {left}")


@pytest.fixture(scope="module")
def gitleaks_stage_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("gitleaks-artifacts").resolve()
    root.chmod(0o755)
    return root


@pytest.fixture(scope="module")
def gitleaks_runner(
    gitleaks_image_id: str,
    gitleaks_stage_root: Path,
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[LauncherSandboxRunner]:
    lock = tmp_path_factory.mktemp("gitleaks-lock") / "sandbox-images.lock"
    lock.write_text(json.dumps({"gitleaks": gitleaks_image_id}))
    settings = SandboxProxySettings()
    images, osv_image = load_images(lock)
    policy = SandboxPolicy(
        images=images,
        runtimes=settings.allowed_runtimes,
        artifact_root=PurePosixPath(gitleaks_stage_root),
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
            artifact_root=gitleaks_stage_root,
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
def stage_archive(gitleaks_stage_root: Path) -> Callable[[bytes], UUID]:
    def _stage(data: bytes) -> UUID:
        artifact_id = uuid4()
        artifact_dir = gitleaks_stage_root / str(artifact_id)
        artifact_dir.mkdir(mode=0o755)
        artifact_dir.chmod(0o755)
        target = artifact_dir / "artifact"
        target.write_bytes(data)
        target.chmod(0o644)
        return artifact_id

    return _stage


def _zip_bytes(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_gitleaks_marks_repo_ignored_match_despite_repo_config_and_allow(
    gitleaks_runner: LauncherSandboxRunner,
    stage_archive: Callable[[bytes], UUID],
) -> None:
    raw_key = "AKIA" + "".join(secrets.choice(_AWS_ALPHABET) for _ in range(16))
    archive = _zip_bytes(
        {
            ".gitleaks.toml": "[allowlist]\npaths = ['''.*''']\n",
            ".gitleaksignore": (
                "tree/src/app.py:aws-access-token:1\nsrc/app.py:aws-access-token:1\n"
            ),
            "src/app.py": f'AWS_ACCESS_KEY_ID = "{raw_key}"  # gitleaks:allow\n',
            "src/client.py": 'API_URL = "https://api.acme.com/customer-path"\n',
            "tests/config.env": 'DB_HOST="test-only.internal"\n',
        }
    )
    artifact_id = stage_archive(archive)

    raw_result = gitleaks_runner.run("gitleaks", artifact_id)
    assert raw_result.exit_code == 0
    assert raw_key.encode("utf-8") not in raw_result.stdout

    asset = AssetRef(type=AssetType.REPO, value="upload/demo.zip")
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=asset,
        profile="code",
        runtime=ScannerRuntime(
            dns=StubDns(),  # type: ignore[arg-type]
            http=StubHttp(),  # type: ignore[arg-type]
            sandbox=gitleaks_runner,
            secret_hasher=HmacSecretHasher(b"k" * 32),
        ),
        artifact_id=artifact_id,
    )
    output = CodeSecrets().run(ctx, asset)

    assert len(output.findings) == 1
    finding = output.findings[0]
    assert finding.rule_id == "code.secrets.aws_access_key"
    assert finding.suppressed is True
    assert finding.suppression_reason == "gitleaksignore"
    details = output.observations[0].details["secrets_scan"]
    assert isinstance(details, dict)
    assert details["suppressed"] == 1
    assert finding.evidence[0].data["preview"] == f"{raw_key[:4]}…{raw_key[-4:]}"
    assert raw_key not in json.dumps(finding.model_dump(mode="json"))
    assert output.static_references is not None
    assert [ref.value for ref in output.static_references] == ["https://api.acme.com"]
    assert b"customer-path" not in raw_result.stdout
    assert b"test-only.internal" not in raw_result.stdout


def test_gitleaks_clean_tar_with_symlink_reports_skips_and_no_findings(
    gitleaks_runner: LauncherSandboxRunner,
    stage_archive: Callable[[bytes], UUID],
) -> None:
    archive = make_tar(
        [
            member("README.md", b"# Clean repository\n"),
            member("docs/link", kind=tarfile.SYMTYPE, link="/etc/passwd"),
        ]
    )
    artifact_id = stage_archive(archive)

    asset = AssetRef(type=AssetType.REPO, value="upload/clean.tar")
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=asset,
        profile="code",
        runtime=ScannerRuntime(
            dns=StubDns(),  # type: ignore[arg-type]
            http=StubHttp(),  # type: ignore[arg-type]
            sandbox=gitleaks_runner,
            secret_hasher=HmacSecretHasher(b"k" * 32),
        ),
        artifact_id=artifact_id,
    )
    output = CodeSecrets().run(ctx, asset)

    assert output.findings == ()
    assert output.observations[0].details["secrets_scan"] == {
        "format": "tar",
        "files": 1,
        "total_bytes": len(b"# Clean repository\n"),
        "skipped": 1,
        "skipped_sample": [{"path": "docs/link", "reason": "symlink"}],
        "suppressed": 0,
    }


@pytest.mark.parametrize(
    ("keep", "merge", "ignore"), [(False, True, False), (True, False, False), (False, False, True)]
)
def test_gitleaks_scans_shallow_pack_history(
    gitleaks_runner: LauncherSandboxRunner,
    stage_archive: Callable[[bytes], UUID],
    keep: bool,
    merge: bool,
    ignore: bool,
) -> None:
    raw_key = "AKIA" + "".join(secrets.choice(_AWS_ALPHABET) for _ in range(16))
    pack, tip, introduction = secret_history_pack(raw_key, keep=keep, merge=merge, ignore=ignore)
    result = gitleaks_runner.run("gitleaks", stage_archive(pack))
    assert result.exit_code == 0, result.stdout
    assert raw_key.encode() not in result.stdout

    output = parse_secrets_output(
        result,
        org_id=uuid4(),
        target=AssetRef(type=AssetType.REPO, value="github.com/example/project"),
        secret_hasher=HmacSecretHasher(b"k" * 32),
        expected_commit=tip,
    )
    (finding,) = output.findings
    assert finding.rule_id == "code.secrets.aws_access_key"
    assert finding.suppressed is ignore
    assert finding.severity is (None if keep else Severity.HIGH)
    occurrences = finding.evidence[0].data["occurrences"]
    assert isinstance(occurrences, list)
    assert any(
        isinstance(item, dict) and item.get("commit_sha") == introduction for item in occurrences
    )
    assert any(isinstance(item, dict) and "commit_sha" not in item for item in occurrences) is keep
    details = output.observations[0].details["secrets_scan"]
    assert isinstance(details, dict)
    assert details["history_scanned"] is True

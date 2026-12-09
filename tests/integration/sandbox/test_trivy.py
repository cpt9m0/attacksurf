"""Real-container tests for the `trivy` CI/Docker/IaC analyzer image (#95, ADR 0016/0018).

Run locally with `SANDBOX_ALLOW_RUNC=true make sandbox-test`, and in CI under `runsc`.
"""

import functools
import io
import json
import os
import re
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
from attacksurf.infra.sandbox import LauncherSandboxRunner
from attacksurf.sandbox_launcher.catalog import CATALOG, load_catalog
from attacksurf.sandbox_launcher.proxy import ProxyClient
from attacksurf.sandbox_launcher.runner import run_sandbox
from attacksurf.sandbox_launcher.server import make_server as make_launcher
from attacksurf.sandbox_proxy.policy import SandboxPolicy, load_images
from attacksurf.sandbox_proxy.server import make_server as make_proxy
from attacksurf.scanners.code.config import CodeConfig
from tests.docker_fakes import serving
from tests.git_pack_fixtures import single_commit_pack
from tests.integration.sandbox.conftest import WALL_TIME_SECONDS, docker
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / "tests" / "fixtures" / "code_config"

pytestmark = [
    pytest.mark.sandbox_runtime,
    pytest.mark.skipif(
        os.environ.get("RUN_SANDBOX_TESTS") != "1",
        reason="needs Docker: RUN_SANDBOX_TESTS=1 (make sandbox-test)",
    ),
]


@pytest.fixture(scope="module")
def trivy_image_id() -> str:
    image = os.environ.get("SANDBOX_TRIVY_IMAGE")
    if not image:
        script = [str(ROOT / "scripts" / "build-sandbox-images.sh"), "trivy"]
        built = subprocess.run(script, capture_output=True, text=True, check=False)  # noqa: S603
        if built.returncode != 0:
            pytest.fail(f"building the trivy image failed:\n{built.stderr[-4000:]}")
        image = built.stdout.split()[-1]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        pytest.fail("the trivy image ID is not a sha256 digest")
    return image


@pytest.fixture(autouse=True)
def no_trivy_container_survives(trivy_image_id: str) -> Iterator[None]:
    yield
    left = docker("ps", "-aq", "--filter", f"ancestor={trivy_image_id}").split()
    if left:
        docker("rm", "--force", *left)
        pytest.fail(f"trivy containers were left behind (now removed): {left}")


@pytest.fixture(scope="module")
def trivy_stage_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("trivy-artifacts").resolve()
    root.chmod(0o755)
    return root


@pytest.fixture(scope="module")
def trivy_runner(
    trivy_image_id: str,
    trivy_stage_root: Path,
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[LauncherSandboxRunner]:
    lock = tmp_path_factory.mktemp("trivy-lock") / "sandbox-images.lock"
    lock.write_text(json.dumps({"trivy": trivy_image_id}))
    settings = SandboxProxySettings()
    images, osv_image = load_images(lock)
    policy = SandboxPolicy(
        images=images,
        runtimes=settings.allowed_runtimes,
        artifact_root=PurePosixPath(trivy_stage_root),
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
            artifact_root=trivy_stage_root,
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
def stage_archive(trivy_stage_root: Path) -> Callable[[bytes], UUID]:
    def _stage(data: bytes) -> UUID:
        artifact_id = uuid4()
        artifact_dir = trivy_stage_root / str(artifact_id)
        artifact_dir.mkdir(mode=0o755)
        artifact_dir.chmod(0o755)
        target = artifact_dir / "artifact"
        target.write_bytes(data)
        target.chmod(0o644)
        return artifact_id

    return _stage


def _zip_dir(directory: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for path in sorted(directory.rglob("*")):
            if path.is_file():
                zf.writestr(path.relative_to(directory).as_posix(), path.read_bytes())
    return buf.getvalue()


def _run_code_config(runner: LauncherSandboxRunner, artifact_id: UUID):
    asset = AssetRef(type=AssetType.REPO, value="upload/demo.zip")
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=asset,
        profile="code",
        runtime=ScannerRuntime(
            dns=StubDns(),  # type: ignore[arg-type]
            http=StubHttp(),  # type: ignore[arg-type]
            sandbox=runner,
        ),
        artifact_id=artifact_id,
    )
    return CodeConfig().run(ctx, asset)


def test_trivy_sandbox_detects_all_three_iac_rules_and_all_ci_docker_rules(
    trivy_runner: LauncherSandboxRunner,
    stage_archive: Callable[[bytes], UUID],
) -> None:
    # Bundle all 11 rule fixtures in one archive (plus a hostile .trivyignore that must be ignored)
    # so the real networkless container proves every rule in a single fast container run.
    buf = io.BytesIO()
    rule_fixtures = [
        ("ci_pull_request_target_checkout", "code.ci.pull_request_target_checkout"),
        ("ci_script_injection", "code.ci.script_injection"),
        ("ci_unpinned_action", "code.ci.unpinned_action"),
        ("ci_excessive_permissions", "code.ci.excessive_permissions"),
        ("docker_root_user", "code.docker.root_user"),
        ("docker_add_remote_url", "code.docker.add_remote_url"),
        ("docker_secret_in_env", "code.docker.secret_in_env"),
        ("docker_latest_tag", "code.docker.latest_tag"),
        ("iac_public_bucket", "code.iac.public_bucket"),
        ("iac_open_ingress", "code.iac.open_ingress"),
        ("iac_privileged_pod", "code.iac.privileged_pod"),
    ]
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(".trivyignore", "AWS-0086\nAWS-0092\nAWS-0107\nKSV-0017\n")
        for folder, _rule in rule_fixtures:
            src = FIXTURES / folder
            for path in sorted(src.rglob("*")):
                if not path.is_file():
                    continue
                rel = path.relative_to(src).as_posix()
                # Keep GitHub workflows at `.github/workflows/<name>` while namespacing others.
                dest = rel if rel.startswith(".github/workflows/") else f"{folder}/{rel}"
                zf.writestr(dest, path.read_bytes())

    artifact_id = stage_archive(buf.getvalue())
    output = _run_code_config(trivy_runner, artifact_id)

    found_rules = {f.rule_id for f in output.findings}
    expected_rules = {rule for _, rule in rule_fixtures}
    assert found_rules == expected_rules
    assert "fixture-db-pass-value" not in json.dumps(output.model_dump(mode="json"))


def test_trivy_sandbox_clean_fixture_stays_silent(
    trivy_runner: LauncherSandboxRunner,
    stage_archive: Callable[[bytes], UUID],
) -> None:
    artifact_id = stage_archive(_zip_dir(FIXTURES / "clean"))

    output = _run_code_config(trivy_runner, artifact_id)

    assert output.findings == ()
    details = output.observations[0].details["config_scan"]
    assert isinstance(details, dict)
    assert details["format"] == "zip"
    assert details["findings_truncated"] is False


def test_trivy_scans_the_extracted_git_tree(
    trivy_runner: LauncherSandboxRunner, stage_archive: Callable[[bytes], UUID]
) -> None:
    pack = single_commit_pack({"Dockerfile": b"FROM alpine:3.22\nUSER root\n"})
    output = _run_code_config(trivy_runner, stage_archive(pack))
    assert {finding.rule_id for finding in output.findings} == {"code.docker.root_user"}
    details = output.observations[0].details["config_scan"]
    assert isinstance(details, dict)
    assert details["format"] == "git_pack"

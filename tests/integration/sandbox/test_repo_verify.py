"""Real-container tests for the `repo-verify` sandbox step (#89, ADR 0017)."""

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
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.infra.sandbox import LauncherSandboxRunner
from attacksurf.sandbox_launcher.catalog import CATALOG, load_catalog
from attacksurf.sandbox_launcher.proxy import ProxyClient
from attacksurf.sandbox_launcher.runner import run_sandbox
from attacksurf.sandbox_launcher.server import make_server as make_launcher
from attacksurf.sandbox_proxy.policy import SandboxPolicy, load_images
from attacksurf.sandbox_proxy.server import make_server as make_proxy
from attacksurf.services.repo_verification import parse_verify_output
from tests.docker_fakes import serving
from tests.git_pack_fixtures import single_commit_pack_and_head
from tests.integration.sandbox.conftest import WALL_TIME_SECONDS, docker

ROOT = Path(__file__).resolve().parents[3]

pytestmark = [
    pytest.mark.sandbox_runtime,
    pytest.mark.skipif(
        os.environ.get("RUN_SANDBOX_TESTS") != "1",
        reason="needs Docker: RUN_SANDBOX_TESTS=1 (make sandbox-test)",
    ),
]


@pytest.fixture(scope="module")
def repo_verify_image_id() -> str:
    image = os.environ.get("SANDBOX_REPO_VERIFY_IMAGE")
    if not image:
        script = [str(ROOT / "scripts" / "build-sandbox-images.sh"), "repo-verify"]
        built = subprocess.run(script, capture_output=True, text=True, check=False)  # noqa: S603
        if built.returncode != 0:
            pytest.fail(f"building the repo-verify image failed:\n{built.stderr[-4000:]}")
        image = built.stdout.split()[-1]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        pytest.fail("the repo-verify image ID is not a sha256 digest")
    return image


@pytest.fixture(autouse=True)
def no_repo_verify_container_survives(repo_verify_image_id: str) -> Iterator[None]:
    yield
    left = docker("ps", "-aq", "--filter", f"ancestor={repo_verify_image_id}").split()
    if left:
        docker("rm", "--force", *left)
        pytest.fail(f"repo-verify containers were left behind (now removed): {left}")


@pytest.fixture(scope="module")
def repo_verify_stage_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("repo-verify-artifacts").resolve()
    root.chmod(0o755)
    return root


@pytest.fixture(scope="module")
def repo_verify_runner(
    repo_verify_image_id: str,
    repo_verify_stage_root: Path,
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[LauncherSandboxRunner]:
    lock = tmp_path_factory.mktemp("repo-verify-lock") / "sandbox-images.lock"
    lock.write_text(json.dumps({"repo-verify": repo_verify_image_id}))
    settings = SandboxProxySettings()
    images, osv_image = load_images(lock)
    policy = SandboxPolicy(
        images=images,
        runtimes=settings.allowed_runtimes,
        artifact_root=PurePosixPath(repo_verify_stage_root),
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
            artifact_root=repo_verify_stage_root,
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
def stage_pack(repo_verify_stage_root: Path) -> Callable[[bytes], UUID]:
    def _stage(data: bytes) -> UUID:
        artifact_id = uuid4()
        artifact_dir = repo_verify_stage_root / str(artifact_id)
        artifact_dir.mkdir(mode=0o755)
        artifact_dir.chmod(0o755)
        target = artifact_dir / "artifact"
        target.write_bytes(data)
        target.chmod(0o644)
        return artifact_id

    return _stage


def test_repo_verify_reads_proof_file_inside_real_sandbox(
    repo_verify_runner: LauncherSandboxRunner,
    stage_pack: Callable[[bytes], UUID],
) -> None:
    pack, head = single_commit_pack_and_head(
        {".attacksurf-verify": b"attacksurf-verification=sandbox-ok\n", "README.md": b"hi\n"}
    )
    result: SandboxResult = repo_verify_runner.run("repo-verify", stage_pack(pack))
    parsed = parse_verify_output(result)

    assert parsed.head_commit == head
    assert parsed.present is True
    assert parsed.oversized is False
    assert parsed.lines == ("attacksurf-verification=sandbox-ok",)


def test_repo_verify_reports_missing_or_symlink_proof_as_absent(
    repo_verify_runner: LauncherSandboxRunner,
    stage_pack: Callable[[bytes], UUID],
) -> None:
    missing_pack, missing_head = single_commit_pack_and_head({"README.md": b"no proof\n"})
    missing = parse_verify_output(repo_verify_runner.run("repo-verify", stage_pack(missing_pack)))
    assert (missing.head_commit, missing.present, missing.lines) == (missing_head, False, ())

    symlink_pack, symlink_head = single_commit_pack_and_head(
        {".attacksurf-verify": b"/etc/passwd"},
        modes={".attacksurf-verify": "120000"},
    )
    symlinked = parse_verify_output(repo_verify_runner.run("repo-verify", stage_pack(symlink_pack)))
    assert (symlinked.head_commit, symlinked.present, symlinked.lines) == (
        symlink_head,
        False,
        (),
    )

"""Real-container tests for the `opengrep` SAST analyzer image (#94, ADR 0016, ADR 0018).

Run locally with `SANDBOX_ALLOW_RUNC=true make sandbox-test`, and in CI under `runsc`.
"""

import functools
import io
import json
import os
import re
import secrets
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
from attacksurf.scanners.code.sast import CodeSast
from attacksurf.scanners.code.sast_output import ALLOWED_SAST_RULES
from tests.docker_fakes import serving
from tests.git_pack_fixtures import single_commit_pack
from tests.integration.sandbox.conftest import WALL_TIME_SECONDS, docker
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

ROOT = Path(__file__).resolve().parents[3]
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "code_sast"
_AWS_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

pytestmark = [
    pytest.mark.sandbox_runtime,
    pytest.mark.skipif(
        os.environ.get("RUN_SANDBOX_TESTS") != "1",
        reason="needs Docker: RUN_SANDBOX_TESTS=1 (make sandbox-test)",
    ),
]


@pytest.fixture(scope="module")
def opengrep_image_id() -> str:
    image = os.environ.get("SANDBOX_OPENGREP_IMAGE")
    if not image:
        script = [str(ROOT / "scripts" / "build-sandbox-images.sh"), "opengrep"]
        built = subprocess.run(script, capture_output=True, text=True, check=False)  # noqa: S603
        if built.returncode != 0:
            pytest.fail(f"building the opengrep image failed:\n{built.stderr[-4000:]}")
        image = built.stdout.split()[-1]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        pytest.fail("the opengrep image ID is not a sha256 digest")
    return image


@pytest.fixture(autouse=True)
def no_opengrep_container_survives(opengrep_image_id: str) -> Iterator[None]:
    yield
    left = docker("ps", "-aq", "--filter", f"ancestor={opengrep_image_id}").split()
    if left:
        docker("rm", "--force", *left)
        pytest.fail(f"opengrep containers were left behind (now removed): {left}")


@pytest.fixture(scope="module")
def opengrep_stage_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("opengrep-artifacts").resolve()
    root.chmod(0o755)
    return root


@pytest.fixture(scope="module")
def opengrep_runner(
    opengrep_image_id: str,
    opengrep_stage_root: Path,
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[LauncherSandboxRunner]:
    lock = tmp_path_factory.mktemp("opengrep-lock") / "sandbox-images.lock"
    lock.write_text(json.dumps({"opengrep": opengrep_image_id}))
    settings = SandboxProxySettings()
    images, osv_image = load_images(lock)
    policy = SandboxPolicy(
        images=images,
        runtimes=settings.allowed_runtimes,
        artifact_root=PurePosixPath(opengrep_stage_root),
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
            artifact_root=opengrep_stage_root,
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
def stage_archive(opengrep_stage_root: Path) -> Callable[[bytes], UUID]:
    def _stage(data: bytes) -> UUID:
        artifact_id = uuid4()
        artifact_dir = opengrep_stage_root / str(artifact_id)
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


def _run_sast(runner: LauncherSandboxRunner, artifact_id: UUID) -> tuple[bytes, object]:
    raw_result = runner.run("opengrep", artifact_id)
    assert raw_result.exit_code == 0, raw_result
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
    return raw_result.stdout, CodeSast().run(ctx, asset)


def test_opengrep_triggers_all_curated_rules_across_five_languages_and_stays_silent_on_clean(
    opengrep_runner: LauncherSandboxRunner,
    stage_archive: Callable[[bytes], UUID],
) -> None:
    archive = _zip_bytes(
        {
            ".semgrepignore": "*\n",
            "python/vuln.py": (FIXTURES_DIR / "python" / "vuln.py.fixture").read_text(
                encoding="utf-8"
            ),
            "python/clean.py": (FIXTURES_DIR / "python" / "clean.py.fixture").read_text(
                encoding="utf-8"
            ),
            "javascript/vuln.js": (FIXTURES_DIR / "javascript" / "vuln.js").read_text(
                encoding="utf-8"
            ),
            "javascript/prod_config.ts": (FIXTURES_DIR / "javascript" / "prod_config.ts").read_text(
                encoding="utf-8"
            ),
            "javascript/clean.js": (FIXTURES_DIR / "javascript" / "clean.js").read_text(
                encoding="utf-8"
            ),
            "go/vuln.go": (FIXTURES_DIR / "go" / "vuln.go").read_text(encoding="utf-8"),
            "go/clean.go": (FIXTURES_DIR / "go" / "clean.go").read_text(encoding="utf-8"),
            "java/Vuln.java": (FIXTURES_DIR / "java" / "Vuln.java").read_text(encoding="utf-8"),
            "java/Clean.java": (FIXTURES_DIR / "java" / "Clean.java").read_text(encoding="utf-8"),
            "php/vuln.php": (FIXTURES_DIR / "php" / "vuln.php").read_text(encoding="utf-8"),
            "php/clean.php": (FIXTURES_DIR / "php" / "clean.php").read_text(encoding="utf-8"),
        }
    )
    artifact_id = stage_archive(archive)

    _, output = _run_sast(opengrep_runner, artifact_id)

    by_lang: dict[str, set[str]] = {}
    for finding in output.findings:  # type: ignore[attr-defined]
        ev = finding.evidence[0].data
        assert "clean" not in str(ev["path"]).lower()
        by_lang.setdefault(str(ev["language"]), set()).add(finding.rule_id)

    for lang in ("python", "javascript", "go", "java", "php"):
        assert by_lang[lang] == ALLOWED_SAST_RULES
    assert by_lang["typescript"] == {"code.sast.debug_mode"}


def test_opengrep_skips_vendored_minified_generated_and_redacts_secrets(
    opengrep_runner: LauncherSandboxRunner,
    stage_archive: Callable[[bytes], UUID],
) -> None:
    raw_key = "AKIA" + "".join(secrets.choice(_AWS_ALPHABET) for _ in range(16))
    archive = _zip_bytes(
        {
            "node_modules/pkg/index.js": (
                FIXTURES_DIR / "skipped" / "node_modules" / "pkg" / "index.js"
            ).read_text(encoding="utf-8"),
            "vendor/lib/vuln.go": (
                FIXTURES_DIR / "skipped" / "vendor" / "lib" / "vuln.go"
            ).read_text(encoding="utf-8"),
            "static/app.min.js": (FIXTURES_DIR / "skipped" / "static" / "app.min.js").read_text(
                encoding="utf-8"
            ),
            "gen/service.pb.go": (FIXTURES_DIR / "skipped" / "gen" / "service.pb.go").read_text(
                encoding="utf-8"
            ),
            "gen/header_gen.py": (
                FIXTURES_DIR / "skipped" / "gen" / "header_gen.py.fixture"
            ).read_text(encoding="utf-8"),
            "src/secret_sqli.py": (
                "def f(c, u):\n"  # noqa: S608
                "    return c.execute("
                f"f\"SELECT * FROM t WHERE k='{raw_key}' AND id={{u}}\")"
                "  # nosemgrep\n"
            ),
        }
    )
    artifact_id = stage_archive(archive)

    raw_stdout, output = _run_sast(opengrep_runner, artifact_id)

    assert raw_key.encode("utf-8") not in raw_stdout
    findings = output.findings  # type: ignore[attr-defined]
    assert len(findings) == 1
    assert findings[0].rule_id == "code.sast.sql_injection"
    assert findings[0].evidence[0].data["path"] == "src/secret_sqli.py"
    assert raw_key not in json.dumps(findings[0].model_dump(mode="json"))
    assert f"{raw_key[:4]}…{raw_key[-4:]}" in str(findings[0].evidence[0].data["snippet"])

    details = output.observations[0].details["sast_scan"]  # type: ignore[attr-defined]
    assert details["skipped_files"] == {
        "vendored": 2,
        "minified": 1,
        "generated": 2,
        "large": 0,
    }


def test_opengrep_scans_the_extracted_git_tree(
    opengrep_runner: LauncherSandboxRunner, stage_archive: Callable[[bytes], UUID]
) -> None:
    pack = single_commit_pack({"app.py": b"print('hello')\n"})
    raw_stdout, _ = _run_sast(opengrep_runner, stage_archive(pack))
    assert json.loads(raw_stdout)["extraction"]["format"] == "git_pack"
    assert json.loads(raw_stdout)["extraction"]["files"] == 1

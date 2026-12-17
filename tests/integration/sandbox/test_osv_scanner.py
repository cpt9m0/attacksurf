"""Real-container tests for the `osv-scanner` analyzer image (#93, ADR 0016, ADR 0018).

Run locally with `SANDBOX_ALLOW_RUNC=true make sandbox-test`, and in CI under `runsc`.
"""

import functools
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import zipfile
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from uuid import UUID, uuid4

import pytest

from attacksurf.config import SandboxLauncherSettings, SandboxProxySettings
from attacksurf.domain.assets import AssetType
from attacksurf.domain.findings import Confidence, Severity
from attacksurf.domain.net import ScannerRuntime
from attacksurf.domain.scanners import AssetRef, ScanContext, ScannerError
from attacksurf.infra.sandbox import LauncherSandboxRunner
from attacksurf.sandbox_launcher.catalog import CATALOG, load_catalog
from attacksurf.sandbox_launcher.proxy import ProxyClient
from attacksurf.sandbox_launcher.runner import run_sandbox
from attacksurf.sandbox_launcher.server import make_server as make_launcher
from attacksurf.sandbox_proxy.policy import SandboxPolicy, load_images
from attacksurf.sandbox_proxy.server import make_server as make_proxy
from attacksurf.scanners.binary.android_sdks import BinaryAndroidSdks
from attacksurf.scanners.code.deps import CodeDeps
from tests.binary_fixtures import CORPUS
from tests.docker_fakes import serving
from tests.git_pack_fixtures import single_commit_pack
from tests.integration.sandbox.conftest import WALL_TIME_SECONDS, docker
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

ROOT = Path(__file__).resolve().parents[3]
OSV_FIXTURES = ROOT / "tests" / "fixtures" / "osv"
ANDROID_FIXTURES = ROOT / "tests" / "fixtures" / "binary_android"
OSV_VOLUME = "attacksurf_osv"
_TEST_VOLUME_LABEL = "1"

pytestmark = [
    pytest.mark.sandbox_runtime,
    pytest.mark.skipif(
        os.environ.get("RUN_SANDBOX_TESTS") != "1",
        reason="needs Docker: RUN_SANDBOX_TESTS=1 (make sandbox-test)",
    ),
]


@pytest.fixture(scope="module")
def osv_image_id() -> str:
    image = os.environ.get("SANDBOX_OSV_SCANNER_IMAGE")
    if not image:
        script = [str(ROOT / "scripts" / "build-sandbox-images.sh"), "osv-scanner"]
        built = subprocess.run(script, capture_output=True, text=True, check=False)  # noqa: S603
        if built.returncode != 0:
            pytest.fail(f"building the osv-scanner image failed:\n{built.stderr[-4000:]}")
        image = built.stdout.split()[-1]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        pytest.fail("the osv-scanner image ID is not a sha256 digest")
    return image


@pytest.fixture(autouse=True)
def no_osv_container_survives(osv_image_id: str) -> Iterator[None]:
    yield
    left = docker("ps", "-aq", "--filter", f"ancestor={osv_image_id}").split()
    if left:
        docker("rm", "--force", *left)
        pytest.fail(f"osv-scanner containers were left behind (now removed): {left}")


def _is_foreign_volume(name: str) -> bool:
    """True when `name` exists and was not created by this test module."""
    binary = shutil.which("docker")
    if binary is None:
        return False
    result = subprocess.run(  # noqa: S603 (read-only docker inspection)
        [
            binary,
            "volume",
            "inspect",
            "--format",
            '{{index .Labels "attacksurf.sandbox-test"}}',
            name,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return False
    return result.stdout.strip() != _TEST_VOLUME_LABEL


def _populate_osv_volume(osv_image_id: str, *, synced_at: datetime) -> None:
    """Seed the `attacksurf_osv` Docker volume with the recorded 3-ecosystem fixture snapshot."""
    # The application and the launcher hardcode this volume name, so it may hold the live
    # snapshot of a running stack on the same daemon. Only overwrite a volume this test module
    # created (marked with a label); anything else is refused before it is modified.
    if _is_foreign_volume(OSV_VOLUME):
        pytest.fail(
            f"refusing to overwrite the existing Docker volume {OSV_VOLUME!r}: it may hold the "
            "application's OSV snapshots. Run the sandbox tests on a dedicated daemon, or "
            "remove the volume once the application stack is down."
        )
    snap_id = "20261201T034500Z-fixture1"
    snap_src = OSV_FIXTURES / "snapshot"
    meta = json.loads((snap_src / "snapshot.json").read_text(encoding="utf-8"))
    meta["synced_at"] = synced_at.astimezone(UTC).isoformat()

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for path in sorted(snap_src.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(snap_src).as_posix()
            data = (
                json.dumps(meta, sort_keys=True).encode("utf-8")
                if rel == "snapshot.json"
                else path.read_bytes()
            )
            info = tarfile.TarInfo(name=f"snapshots/{snap_id}/{rel}")
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo(name="current")
        link.type = tarfile.SYMTYPE
        link.linkname = f"snapshots/{snap_id}"
        tf.addfile(link)

    docker(
        "volume",
        "create",
        "--label",
        "attacksurf.sandbox-test=1",
        OSV_VOLUME,
    )
    # Extract tar stream into the named volume using the built image as root (setup only).
    script = (
        "import io, os, shutil, sys, tarfile\n"
        "for entry in os.listdir('/data/osv'):\n"
        "    p = os.path.join('/data/osv', entry)\n"
        "    if os.path.islink(p) or os.path.isfile(p): os.unlink(p)\n"
        "    else: shutil.rmtree(p)\n"
        "with tarfile.open(fileobj=io.BytesIO(sys.stdin.buffer.read()), mode='r:') as tf:\n"
        "    tf.extractall('/data/osv')\n"
        "for root, dirs, files in os.walk('/data/osv'):\n"
        "    os.chmod(root, 0o755)\n"
        "    for d in dirs: os.chmod(os.path.join(root, d), 0o755)\n"
        "    for f in files:\n"
        "        fp = os.path.join(root, f)\n"
        "        if not os.path.islink(fp): os.chmod(fp, 0o644)\n"
    )
    docker_bin = shutil.which("docker")
    assert docker_bin is not None
    proc = subprocess.run(  # noqa: S603 (fixed test fixture volume setup)
        [
            docker_bin,
            "run",
            "--rm",
            "-i",
            "--user",
            "0:0",
            "--network=none",
            "-v",
            f"{OSV_VOLUME}:/data/osv",
            osv_image_id,
            "/usr/local/bin/python",
            "-c",
            script,
        ],
        input=buf.getvalue(),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        pytest.fail(f"failed to populate {OSV_VOLUME}: {proc.stderr.decode('utf-8', 'replace')}")


@pytest.fixture(scope="module")
def osv_stage_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("osv-artifacts").resolve()
    root.chmod(0o755)
    return root


@pytest.fixture(scope="module")
def osv_runner(
    osv_image_id: str,
    osv_stage_root: Path,
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[LauncherSandboxRunner]:
    lock = tmp_path_factory.mktemp("osv-lock") / "sandbox-images.lock"
    lock.write_text(json.dumps({"osv-scanner": osv_image_id}))
    settings = SandboxProxySettings()
    images, osv_image = load_images(lock)
    policy = SandboxPolicy(
        images=images,
        runtimes=settings.allowed_runtimes,
        artifact_root=PurePosixPath(osv_stage_root),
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
            artifact_root=osv_stage_root,
            run=functools.partial(
                run_sandbox, proxy_client, runtime=runtime, wall_time=WALL_TIME_SECONDS
            ),
            max_concurrent_runs=2,
        )
        try:
            with serving(launcher):
                yield LauncherSandboxRunner(
                    f"http://127.0.0.1:{launcher.server_address[1]}", timeout_seconds=120
                )
        finally:
            docker_bin = shutil.which("docker")
            if docker_bin:
                subprocess.run([docker_bin, "volume", "rm", "-f", OSV_VOLUME], check=False)  # noqa: S603


@pytest.fixture
def stage_archive(osv_stage_root: Path) -> Callable[[bytes], UUID]:
    def _stage(data: bytes) -> UUID:
        artifact_id = uuid4()
        artifact_dir = osv_stage_root / str(artifact_id)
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
        for path in sorted(directory.iterdir()):
            if path.is_file():
                zf.writestr(path.name, path.read_bytes())
    return buf.getvalue()


@pytest.mark.parametrize("git_pack", [False, True], ids=["archive", "git-pack"])
def test_osv_scanner_matches_three_ecosystems_and_manifest_low_confidence_in_sandbox(
    osv_image_id: str,
    osv_runner: LauncherSandboxRunner,
    stage_archive: Callable[[bytes], UUID],
    git_pack: bool,
) -> None:
    _populate_osv_volume(osv_image_id, synced_at=datetime.now(UTC))

    # 1. Three-ecosystem lockfiles (PyPI, npm, Go) -> Confidence.HIGH
    directory = OSV_FIXTURES / "multi_ecosystem"
    snapshot = (
        single_commit_pack({p.name: p.read_bytes() for p in directory.iterdir() if p.is_file()})
        if git_pack
        else _zip_dir(directory)
    )
    multi_id = stage_archive(snapshot)
    asset = AssetRef(type=AssetType.REPO, value="upload/multi.zip")
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=asset,
        profile="code",
        runtime=ScannerRuntime(
            dns=StubDns(),  # type: ignore[arg-type]
            http=StubHttp(),  # type: ignore[arg-type]
            sandbox=osv_runner,
        ),
        artifact_id=multi_id,
    )
    output = CodeDeps().run(ctx, asset)
    details = output.observations[0].details["deps_scan"]
    assert isinstance(details, dict)
    extraction = details["extraction"]
    assert isinstance(extraction, dict)
    assert extraction["format"] == ("git_pack" if git_pack else "zip")
    by_loc = {f.location: f for f in output.findings}
    assert set(by_loc) == {
        "PyPI:requests@2.31.0",
        "PyPI:urllib3@2.2.1",
        "npm:lodash@4.17.20",
        "npm:minimist@1.2.5",
        "Go:golang.org/x/net@0.20.0",
        "Go:golang.org/x/crypto@0.28.0",
    }
    assert all(f.confidence is Confidence.HIGH for f in output.findings)
    assert by_loc["npm:minimist@1.2.5"].severity is Severity.CRITICAL
    assert by_loc["npm:minimist@1.2.5"].evidence[0].data["dev_only"] is True
    assert by_loc["Go:golang.org/x/crypto@0.28.0"].evidence[0].data["direct"] is False

    # 2. Manifest-only archive -> Confidence.LOW
    manifest_id = stage_archive(_zip_dir(OSV_FIXTURES / "manifest_only"))
    ctx_manifest = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=asset,
        profile="code",
        runtime=ctx.runtime,
        artifact_id=manifest_id,
    )
    out_manifest = CodeDeps().run(ctx_manifest, asset)
    assert {f.location for f in out_manifest.findings} == {
        "Maven:org.apache.logging.log4j:log4j-core@2.14.1",
        "PyPI:requests@2.31.0",
    }
    assert all(f.confidence is Confidence.LOW for f in out_manifest.findings)


def test_osv_scanner_fails_closed_when_snapshot_is_stale(
    osv_image_id: str,
    osv_runner: LauncherSandboxRunner,
    stage_archive: Callable[[bytes], UUID],
) -> None:
    _populate_osv_volume(osv_image_id, synced_at=datetime.now(UTC) - timedelta(days=8))
    artifact_id = stage_archive(_zip_dir(OSV_FIXTURES / "multi_ecosystem"))
    asset = AssetRef(type=AssetType.REPO, value="upload/stale.zip")
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=asset,
        profile="code",
        runtime=ScannerRuntime(
            dns=StubDns(),  # type: ignore[arg-type]
            http=StubHttp(),  # type: ignore[arg-type]
            sandbox=osv_runner,
        ),
        artifact_id=artifact_id,
    )
    with pytest.raises(ScannerError, match="older than 7 days"):
        CodeDeps().run(ctx, asset)


def test_binary_android_sdks_matches_okhttp_and_extracts_trackers_in_sandbox(
    osv_image_id: str,
    osv_runner: LauncherSandboxRunner,
    stage_archive: Callable[[bytes], UUID],
) -> None:
    _populate_osv_volume(osv_image_id, synced_at=datetime.now(UTC))
    apk_id = stage_archive((ANDROID_FIXTURES / "apk_sdks.apk").read_bytes())
    asset = AssetRef(type=AssetType.BINARY, value="sha256:" + "a" * 64)
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=asset,
        profile="binary_static",
        runtime=ScannerRuntime(
            dns=StubDns(),  # type: ignore[arg-type]
            http=StubHttp(),  # type: ignore[arg-type]
            sandbox=osv_runner,
        ),
        artifact_id=apk_id,
    )
    output = BinaryAndroidSdks().run(ctx, asset)
    assert len(output.findings) == 1
    finding = output.findings[0]
    assert finding.rule_id == "binary.android.vulnerable_library"
    assert finding.location == "Maven:com.squareup.okhttp3:okhttp@4.9.1"
    assert finding.severity is Severity.HIGH
    assert finding.confidence is Confidence.HIGH
    ev = finding.evidence[0].data
    assert ev["fixed_versions"] == ["4.9.2"]
    assert ev["advisories"][0]["id"] == "GHSA-3cqm-mf7h-prrj"  # type: ignore[index]
    assert ev["advisories"][0]["cve_aliases"] == ["CVE-2021-0341"]  # type: ignore[index]

    details = output.observations[0].details["android_sdks"]
    assert isinstance(details, dict)
    assert details["build_metadata"]["agp_version"] == "8.3.1"  # type: ignore[index]
    tracker_names = {t["name"] for t in details["trackers"]}  # type: ignore[index,union-attr]
    assert {"Firebase Analytics", "Google Mobile Ads", "AppsFlyer"} <= tracker_names
    sources = {src for sdk in details["sdks"] for src in sdk["sources"]}  # type: ignore[index,union-attr]
    assert {"meta_inf_version", "gradle_metadata", "dex_package"} <= sources

    # Non-APK ZIP (.ipa) passes through cleanly with 0 findings and no observation.
    ipa_id = stage_archive(CORPUS["app.ipa"])
    ipa_ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=asset,
        profile="binary_static",
        runtime=ctx.runtime,
        artifact_id=ipa_id,
    )
    ipa_out = BinaryAndroidSdks().run(ipa_ctx, asset)
    assert ipa_out.findings == ()
    assert ipa_out.observations == ()

    # Stale OSV snapshot fails closed for APKs.
    _populate_osv_volume(osv_image_id, synced_at=datetime.now(UTC) - timedelta(days=8))
    with pytest.raises(ScannerError, match="older than 7 days"):
        BinaryAndroidSdks().run(ctx, asset)

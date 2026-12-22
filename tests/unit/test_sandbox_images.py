"""The sandbox fixture image (ADR 0016) and the script that builds it, without a Docker daemon.

The fixture's behavior inside a real sandbox is checked by the runtime tests; here the probe runs on
the host with its paths pointed at `tmp_path` and the network stubbed, so nothing is written
outside the test directory and no connection is attempted.
"""

import ast
import errno
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
import yaml

from attacksurf.domain.assets import AssetType
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scanners import AssetRef
from attacksurf.sandbox_launcher.container import SANDBOX_USER
from attacksurf.sandbox_launcher.stream import MAX_STDOUT_BYTES
from attacksurf.scanners.binary.android_output import parse_binary_android_output
from tests.fixtures.binary_ios.build_ipas import _der_tlv, make_cms_mobileprovision

ROOT = Path(__file__).resolve().parents[2]
IMAGES = ROOT / "sandbox" / "images"
FIXTURE = IMAGES / "fixture"
PROBE = FIXTURE / "probe.py"
BUILD_SCRIPT = ROOT / "scripts" / "build-sandbox-images.sh"
BASH = shutil.which("bash") or "/bin/bash"
IMAGE_ID = "sha256:" + "ab" * 32
PROBE_KEYS = {
    "network_connect_allowed",
    "dns_resolve_allowed",
    "input_files",
    "input_write_allowed",
    "input_create_allowed",
    "root_write_allowed",
    "scratch_write_allowed",
    "scratch_exec_allowed",
    "uid",
    "gid",
    "cap_eff",
    "no_new_privs",
    "docker_socket_present",
    "env_names",
    "kernel_release",
    "network_error",
    "writable_dirs",
    "walk_truncated",
}
FROM_LINE = re.compile(r"^FROM\s+(\S+)", re.MULTILINE)


def run_fixture(*argv: str) -> subprocess.CompletedProcess[bytes]:
    # -I -S: no site-packages and no environment, like the image holding only this file.
    command = [sys.executable, "-I", "-S", str(PROBE), *argv]
    return subprocess.run(command, check=False, capture_output=True)  # noqa: S603


def load_probe() -> ModuleType:
    spec = importlib.util.spec_from_file_location("fixture_probe", PROBE)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _refuse(*_args: object, **_kwargs: object) -> None:
    raise OSError("network is unreachable")


@pytest.fixture
def probe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """The probe with every path under `tmp_path` and both network calls refused."""
    module = load_probe()
    for name in ("input", "scratch", "root"):
        (tmp_path / name).mkdir()
    (tmp_path / "input" / "hello.txt").write_text("hello\n")
    monkeypatch.setattr(module, "INPUT_DIR", str(tmp_path / "input"))
    monkeypatch.setattr(module, "SCRATCH_DIR", str(tmp_path / "scratch"))
    monkeypatch.setattr(module, "ROOT_PROBE_PATH", str(tmp_path / "root" / ".attacksurf-probe"))
    monkeypatch.setattr(module, "DOCKER_SOCKET", str(tmp_path / "docker.sock"))
    # Without this the probe would walk, and try to write all over, the host's filesystem.
    monkeypatch.setattr(module, "WALK_ROOT", str(tmp_path))
    monkeypatch.setattr(module.socket, "create_connection", _refuse)
    monkeypatch.setattr(module.socket, "getaddrinfo", _refuse)
    return module


def run_build(
    tmp_path: Path, *names: str, image_id: str = IMAGE_ID, build_status: int = 0
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Run the build script against a `docker` stub that logs its arguments."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "docker.log"
    docker = bin_dir / "docker"
    docker.write_text(
        "#!/usr/bin/env bash\n"
        f"echo \"$*\" >> '{log}'\n"
        'case "$1" in\n'
        f"  build) exit {build_status} ;;\n"
        f"  image) echo '{image_id}' ;;\n"
        "esac\n"
    )
    docker.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"}
    result = subprocess.run(  # noqa: S603 (fixed local script, stubbed docker)
        [BASH, str(BUILD_SCRIPT), *names],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return result, log


# Happy path


def test_fixture_ok_prints_one_json_line() -> None:
    result = run_fixture("ok")

    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [b'{"status": "ok"}']


def test_fixture_flood_prints_more_than_the_output_cap() -> None:
    result = run_fixture("flood")

    assert result.returncode == 0, result.stderr
    assert len(result.stdout) > MAX_STDOUT_BYTES


def test_fixture_probe_reports_every_key(probe: ModuleType) -> None:
    facts = probe.probe()

    assert set(facts) == PROBE_KEYS
    assert json.loads(json.dumps(facts)) == facts
    assert facts["network_connect_allowed"] is False
    assert facts["network_error"] == "OSError"
    assert facts["walk_truncated"] is False
    assert facts["dns_resolve_allowed"] is False
    assert facts["input_files"] == 1
    assert facts["docker_socket_present"] is False
    assert facts["uid"] == os.getuid()


def test_fixture_probe_names_the_connect_error(
    probe: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreachable(*_args: object, **_kwargs: object) -> None:
        raise OSError(errno.ENETUNREACH, "Network is unreachable")

    monkeypatch.setattr(probe.socket, "create_connection", unreachable)

    facts = probe.probe()

    assert facts["network_connect_allowed"] is False
    assert facts["network_error"] == "ENETUNREACH"


def test_fixture_probe_reports_a_connect_that_worked(
    probe: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Connection:
        def close(self) -> None:
            pass

    monkeypatch.setattr(probe.socket, "create_connection", lambda *_a, **_kw: Connection())

    facts = probe.probe()

    assert facts["network_connect_allowed"] is True
    assert facts["network_error"] is None


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file modes")
def test_fixture_probe_lists_only_writable_directories_and_whether_they_run_files(
    probe: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    walk = tmp_path / "walk"
    (walk / "open").mkdir(parents=True)
    (walk / "locked" / "nested-open").mkdir(parents=True)
    (tmp_path / "outside").mkdir()
    (walk / "link").symlink_to(tmp_path / "outside", target_is_directory=True)
    (walk / "locked").chmod(0o555)
    monkeypatch.setattr(probe, "WALK_ROOT", str(walk))
    try:
        facts = probe.probe()
    finally:
        (walk / "locked").chmod(0o755)

    # `locked` is closed, but what is inside it is still searched; the link is not followed.
    assert set(facts["writable_dirs"]) == {
        str(walk),
        str(walk / "open"),
        str(walk / "locked" / "nested-open"),
    }
    assert facts["writable_dirs"][str(walk / "open")] is True
    assert list(walk.rglob(".attacksurf-probe")) == []


def test_fixture_probe_does_not_walk_the_skipped_directories(
    probe: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "walk" / "proc" / "inner").mkdir(parents=True)
    monkeypatch.setattr(probe, "WALK_ROOT", str(tmp_path / "walk"))
    monkeypatch.setattr(probe, "SKIPPED_DIRS", (str(tmp_path / "walk" / "proc"),))

    facts = probe.probe()

    assert set(facts["writable_dirs"]) == {str(tmp_path / "walk")}


def test_fixture_probe_says_when_the_walk_was_cut_short(
    probe: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(probe, "MAX_WALKED_DIRS", 1)

    facts = probe.probe()

    assert facts["walk_truncated"] is True


def test_fixture_probe_removes_its_script_when_it_cannot_run_it(
    probe: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse_mode(*_args: object, **_kwargs: object) -> None:
        raise PermissionError("not permitted")

    monkeypatch.setattr(probe.os, "chmod", refuse_mode)

    facts = probe.probe()

    assert facts["scratch_exec_allowed"] is False
    assert list((tmp_path / "scratch").iterdir()) == []


def test_fixture_probe_tests_the_root_where_only_a_read_only_root_can_block_it() -> None:
    # `/etc` is closed to the sandbox user anyway, and `/tmp` is its own mount (ADR 0034).
    assert load_probe().ROOT_PROBE_PATH == "/var/tmp/.attacksurf-probe"  # noqa: S108


def test_build_script_builds_each_image_and_prints_its_id(tmp_path: Path) -> None:
    result, log = run_build(tmp_path)

    names = sorted(d.name for d in IMAGES.iterdir() if (d / "Dockerfile").is_file())
    assert result.returncode == 0, result.stderr
    assert sorted(result.stdout.splitlines()) == [f"{name} {IMAGE_ID}" for name in names]
    calls = log.read_text().splitlines()
    assert (
        "build --tag attacksurf-sandbox-fixture:ci -f sandbox/images/fixture/Dockerfile ." in calls
    )
    assert "image inspect --format {{.Id}} attacksurf-sandbox-fixture:ci" in calls


def test_build_script_writes_lock_file_when_requested(tmp_path: Path) -> None:
    lock_path = tmp_path / "out" / "images.lock"
    result, _log = run_build(tmp_path, "--write-lock", str(lock_path), "fixture")

    assert result.returncode == 0, result.stderr
    assert json.loads(lock_path.read_text()) == {"fixture": IMAGE_ID}


def test_every_sandbox_image_has_allowlist_dockerignore() -> None:
    dockerfiles = sorted(IMAGES.glob("*/Dockerfile"))
    assert dockerfiles
    for dockerfile in dockerfiles:
        ignore_file = dockerfile.with_name("Dockerfile.dockerignore")
        assert ignore_file.is_file(), f"Missing {ignore_file}"
        lines = [line.strip() for line in ignore_file.read_text().splitlines() if line.strip()]
        assert lines[0] == "*", f"{ignore_file} must start with `*` allow-list ignore"
        assert any(line.startswith("!") for line in lines[1:]), ignore_file


def test_build_script_builds_only_the_named_image(tmp_path: Path) -> None:
    result, _log = run_build(tmp_path, "fixture")

    assert result.returncode == 0, result.stderr
    assert result.stdout == f"fixture {IMAGE_ID}\n"


# Boundary cases


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file modes")
def test_fixture_probe_reports_scratch_writable_and_input_blocked_by_permissions(
    probe: ModuleType, tmp_path: Path
) -> None:
    (tmp_path / "input" / "hello.txt").chmod(0o444)
    (tmp_path / "input").chmod(0o555)
    try:
        facts = probe.probe()
    finally:
        (tmp_path / "input").chmod(0o755)

    assert facts["input_write_allowed"] is False
    assert facts["input_create_allowed"] is False
    assert facts["scratch_write_allowed"] is True
    assert facts["root_write_allowed"] is True


def test_fixture_probe_reports_no_input_write_without_an_input_file(
    probe: ModuleType, tmp_path: Path
) -> None:
    (tmp_path / "input" / "hello.txt").unlink()

    facts = probe.probe()

    assert facts["input_files"] == 0
    assert facts["input_write_allowed"] is None


def test_fixture_probe_reports_missing_process_status_as_null(
    probe: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(probe, "PROC_STATUS", str(tmp_path / "no-such-status"))

    facts = probe.probe()

    assert facts["cap_eff"] is None
    assert facts["no_new_privs"] is None


def test_fixture_probe_never_prints_environment_values(
    probe: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROBE_SECRET", "s3cr3t-value")

    facts = probe.probe()

    assert "PROBE_SECRET" in facts["env_names"]
    assert "s3cr3t-value" not in json.dumps(facts)


def test_fixture_probe_cleans_up_what_it_created(probe: ModuleType, tmp_path: Path) -> None:
    probe.probe()

    assert list((tmp_path / "scratch").iterdir()) == []
    assert list((tmp_path / "root").iterdir()) == []
    assert [p.name for p in (tmp_path / "input").iterdir()] == ["hello.txt"]
    assert (tmp_path / "input" / "hello.txt").read_text() == "hello\n"


# Invalid inputs


@pytest.mark.parametrize("argv", [("nope",), (), ("ok", "extra")], ids=["unknown", "none", "two"])
def test_fixture_rejects_a_bad_mode(argv: tuple[str, ...]) -> None:
    result = run_fixture(*argv)

    assert result.returncode == 2
    assert result.stdout == b""
    assert b"usage" in result.stderr


@pytest.mark.parametrize("name", ["nope", "../fixture", "Fixture"])
def test_build_script_rejects_an_unknown_image_name(tmp_path: Path, name: str) -> None:
    result, log = run_build(tmp_path, name)

    assert result.returncode != 0
    assert result.stdout == ""
    assert not log.exists(), "docker must not be called for a bad name"


def test_build_script_fails_when_the_image_id_is_malformed(tmp_path: Path) -> None:
    result, _log = run_build(tmp_path, "fixture", image_id="abc")

    assert result.returncode != 0
    assert result.stdout == ""


def test_build_script_fails_when_docker_build_fails(tmp_path: Path) -> None:
    result, log = run_build(tmp_path, "fixture", build_status=1)

    assert result.returncode != 0
    assert result.stdout == ""
    assert not any(call.startswith("image") for call in log.read_text().splitlines())


# Neighbor rejection and drift guards


def test_fixture_base_image_matches_the_app_base() -> None:
    app_base = FROM_LINE.findall((ROOT / "Dockerfile").read_text())[0]
    fixture_bases = FROM_LINE.findall((FIXTURE / "Dockerfile").read_text())

    assert fixture_bases == [app_base]


def test_every_sandbox_image_pins_its_base_by_digest() -> None:
    dockerfiles = sorted(IMAGES.glob("*/Dockerfile"))

    assert dockerfiles
    for dockerfile in dockerfiles:
        for base in FROM_LINE.findall(dockerfile.read_text()):
            assert re.fullmatch(r"\S+@sha256:[0-9a-f]{64}", base), dockerfile


def test_fixture_probe_imports_only_the_standard_library() -> None:
    tree = ast.parse(PROBE.read_text())

    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "the probe is a single file"
            imported.add((node.module or "").split(".")[0])
    assert imported
    assert imported <= sys.stdlib_module_names


def test_fixture_image_runs_as_the_sandbox_user() -> None:
    users = re.findall(r"^USER\s+(\S+)", (FIXTURE / "Dockerfile").read_text(), re.MULTILINE)

    assert users == [SANDBOX_USER]


def test_fixture_image_lets_the_sandbox_user_reach_the_probe() -> None:
    copies = re.findall(r"^COPY\s+--chmod=(\d+)\s", (FIXTURE / "Dockerfile").read_text(), re.M)

    # BuildKit applies the mode to the directories COPY creates, so a mode without the
    # search bit for "other" leaves /opt/fixture closed to the non-root sandbox user.
    assert copies
    assert all(int(mode, 8) & 0o005 == 0o005 for mode in copies)


def test_build_script_is_executable() -> None:
    assert os.access(BUILD_SCRIPT, os.X_OK), "the Makefile runs it directly"


def test_dependabot_watches_the_sandbox_images() -> None:
    config = (ROOT / ".github" / "dependabot.yml").read_text()

    entries = config.split("- package-ecosystem:")
    docker = next(entry for entry in entries if entry.split("\n", 1)[0].strip() == "docker")
    assert '"/sandbox/images/*"' in docker


def test_dependabot_groups_docker_updates() -> None:
    config = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text())
    docker = next(
        entry for entry in config["updates"] if entry.get("package-ecosystem") == "docker"
    )

    assert docker["groups"] == {"docker-images": {"patterns": ["*"]}}


def test_dependabot_ignores_postgres_major_upgrades() -> None:
    config = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text())
    compose = next(
        entry for entry in config["updates"] if entry.get("package-ecosystem") == "docker-compose"
    )

    assert {
        "dependency-name": "postgres",
        "update-types": ["version-update:semver-major"],
    } in compose["ignore"]


def _load_binary_native_analyze(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    stub_lief = ModuleType("lief")
    stub_lief.logging = SimpleNamespace(disable=lambda: None)  # type: ignore[attr-defined]
    for sub in ("ELF", "PE", "MachO"):
        setattr(stub_lief, sub, SimpleNamespace(Binary=object))
    monkeypatch.setitem(sys.modules, "lief", stub_lief)
    spec = importlib.util.spec_from_file_location(
        "binary_native_analyze", IMAGES / "binary-native" / "analyze.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_binary_native_image_matches_base_runs_as_sandbox_user_and_pins_lief() -> None:
    image_dir = IMAGES / "binary-native"
    dockerfile = (image_dir / "Dockerfile").read_text()
    app_base = FROM_LINE.findall((ROOT / "Dockerfile").read_text())[0]

    assert FROM_LINE.findall(dockerfile) == [app_base]
    assert re.findall(r"^USER\s+(\S+)", dockerfile, re.MULTILINE) == [SANDBOX_USER]
    assert "--require-hashes" in dockerfile
    assert "--only-binary=:all:" in dockerfile
    assert "COPY --chmod=0644 sandbox/images/binary-native/requirements.txt" in dockerfile
    assert "--no-compile" in dockerfile
    copy_sig = (
        "COPY --chmod=0644 sandbox/images/binary-native/signatures.py "
        "/opt/binary-native/signatures.py"
    )
    copy_ipa_common = (
        "COPY --chmod=0644 sandbox/images/binary-native/ipa_common.py "
        "/opt/binary-native/ipa_common.py"
    )
    copy_ios = (
        "COPY --chmod=0755 sandbox/images/binary-native/analyze_ios.py "
        "/opt/binary-native/analyze_ios.py"
    )
    assert copy_sig in dockerfile
    assert copy_ipa_common in dockerfile
    assert copy_ios in dockerfile
    assert (image_dir / "signatures.py").is_file()
    assert (image_dir / "ipa_common.py").is_file()
    assert (image_dir / "analyze_ios.py").is_file()
    reqs = (image_dir / "requirements.txt").read_text()
    assert "lief==1.0.0" in reqs
    assert "--hash=sha256:" in reqs
    assert (image_dir / "LICENSE-LIEF.txt").is_file()
    notice = (ROOT / "NOTICE").read_text()
    assert "LIEF 1.0.0" in notice
    assert "Apache-2.0" in notice


def test_binary_android_image_matches_base_runs_as_sandbox_user_and_pins_androguard() -> None:
    image_dir = IMAGES / "binary-android"
    dockerfile = (image_dir / "Dockerfile").read_text()
    app_base = FROM_LINE.findall((ROOT / "Dockerfile").read_text())[0]

    assert FROM_LINE.findall(dockerfile) == [app_base]
    assert re.findall(r"^USER\s+(\S+)", dockerfile, re.MULTILINE) == [SANDBOX_USER]
    assert "TMPDIR=/scratch" in dockerfile
    assert "--require-hashes" in dockerfile
    assert "--only-binary=:all:" in dockerfile
    assert "--no-compile" in dockerfile
    assert "COPY --chmod=0644 sandbox/images/binary-android/requirements.txt" in dockerfile
    assert (
        "COPY --chmod=0755 sandbox/images/binary-android/analyze.py /opt/binary-android/analyze.py"
        in dockerfile
    )
    reqs = (image_dir / "requirements.txt").read_text()
    assert "androguard==4.1.4" in reqs
    assert "apkInspector==1.3.7" in reqs
    assert "--hash=sha256:" in reqs
    assert (image_dir / "LICENSE-ANDROGUARD.txt").is_file()
    assert (image_dir / "LICENSE-APKINSPECTOR.txt").is_file()
    notice = (ROOT / "NOTICE").read_text()
    assert "androguard 4.1.4" in notice
    assert "apkInspector 1.3.7" in notice


def _load_ipa_common(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    stub_lief = ModuleType("lief")
    stub_lief.logging = SimpleNamespace(disable=lambda: None)  # type: ignore[attr-defined]
    stub_lief.MachO = SimpleNamespace(Binary=object)  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "lief", stub_lief)
    spec = importlib.util.spec_from_file_location(
        "binary_native_ipa_common", IMAGES / "binary-native" / "ipa_common.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ipa_common_rejects_xml_entity_and_polyglot_app_bundles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ipa_common = _load_ipa_common(monkeypatch)
    with pytest.raises(ipa_common.BinaryRejected, match="corrupt_binary"):
        ipa_common.parse_plist_bytes(
            b'<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            b"<plist><dict/></plist>"
        )

    polyglot = tmp_path / "poly.ipa"
    with zipfile.ZipFile(polyglot, "w") as zf:
        zf.writestr("Payload/One.app/Info.plist", b"")
        zf.writestr("Payload/Two.app/Info.plist", b"")
    with (
        zipfile.ZipFile(polyglot, "r") as zf,
        pytest.raises(ipa_common.BinaryRejected, match="corrupt_binary"),
    ):
        ipa_common.find_app_bundle(zf)

    traversal = tmp_path / "slip.ipa"
    with zipfile.ZipFile(traversal, "w") as zf:
        zf.writestr("Payload/One.app/../../evil", b"x")
    with (
        zipfile.ZipFile(traversal, "r") as zf,
        pytest.raises(ipa_common.BinaryRejected, match="corrupt_binary"),
    ):
        ipa_common.read_bounded_zip_entry(zf, zf.infolist()[0], 1024)


def test_ipa_common_unwraps_ber_indefinite_cms_and_der_entitlements(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ipa_common = _load_ipa_common(monkeypatch)
    cms = make_cms_mobileprovision(
        {"Name": "BER Profile", "Entitlements": {"get-task-allow": True}},
        ber_indefinite=True,
    )
    unwrapped = ipa_common.extract_cms_signed_data_content(cms)
    parsed = ipa_common.parse_plist_bytes(unwrapped)
    assert parsed["Name"] == "BER Profile"
    assert parsed["Entitlements"]["get-task-allow"] is True

    # Construct minimal ASN.1 DER entitlements blob matching Apple CoreEntitlements format:
    # [APPLICATION 16](INTEGER 1, [CONTEXT-SPECIFIC 16](SEQ(key, bool), SEQ(key, SEQ(str))))
    key_node = _der_tlv(0x0C, b"get-task-allow")
    val_node = _der_tlv(0x01, b"\xff")
    pair = _der_tlv(0x30, key_node + val_node)
    assoc_pair = _der_tlv(
        0x30,
        _der_tlv(0x0C, b"com.apple.developer.associated-domains")
        + _der_tlv(0x30, _der_tlv(0x0C, b"applinks:app.acme.example")),
    )
    der_blob = _der_tlv(0x70, _der_tlv(0x02, b"\x01") + _der_tlv(0xB0, pair + assoc_pair))
    assert ipa_common.parse_der_entitlements(der_blob) == {
        "get-task-allow": True,
        "com.apple.developer.associated-domains": ["applinks:app.acme.example"],
    }


def _load_binary_native_module(
    monkeypatch: pytest.MonkeyPatch, name: str, filename: str
) -> ModuleType:
    stub_lief = ModuleType("lief")
    stub_lief.logging = SimpleNamespace(disable=lambda: None)  # type: ignore[attr-defined]
    stub_lief.MachO = SimpleNamespace(Binary=object)  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "lief", stub_lief)
    spec = importlib.util.spec_from_file_location(name, IMAGES / "binary-native" / filename)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ipa_common_rejects_malformed_xml_utf16_entity_corrupt_deflate_and_long_oid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ipa_common = _load_ipa_common(monkeypatch)

    # Malformed XML raises ExpatError in plistlib; must map to corrupt_binary.
    with pytest.raises(ipa_common.BinaryRejected, match="corrupt_binary"):
        ipa_common.parse_plist_bytes(b"<plist><dict><unclosed>")

    # UTF-16 XML plist with <!ENTITY bypasses ASCII regex; expat handler must reject it.
    utf16_entity = (
        '<?xml version="1.0" encoding="UTF-16"?>'
        '<!DOCTYPE plist [<!ENTITY xxe "boom">]>'
        "<plist><dict/></plist>"
    ).encode("utf-16")
    with pytest.raises(ipa_common.BinaryRejected, match="corrupt_binary"):
        ipa_common.parse_plist_bytes(utf16_entity)

    # Standard Apple DOCTYPE plist without entity declarations continues to parse.
    valid_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        b'"http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
        b'<plist version="1.0"><dict><key>k</key><string>v</string></dict></plist>'
    )
    assert ipa_common.parse_plist_bytes(valid_xml) == {"k": "v"}

    # Corrupt Deflate block header raises zlib.error; must map to corrupt_binary.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.txt", b"hello world " * 500)
    raw = bytearray(buf.getvalue())
    raw[35] = 0x06
    bad_zip = tmp_path / "bad_deflate.zip"
    bad_zip.write_bytes(raw)
    with (
        zipfile.ZipFile(bad_zip, "r") as zf,
        pytest.raises(ipa_common.BinaryRejected, match="corrupt_binary"),
    ):
        ipa_common.read_bounded_zip_entry(zf, zf.infolist()[0], 1024 * 1024)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    with (
        zipfile.ZipFile(bad_zip, "r") as zf,
        pytest.raises(ipa_common.BinaryRejected, match="corrupt_binary"),
    ):
        ipa_common.extract_zip_entry_to_scratch(
            zf, zf.infolist()[0], str(scratch), max_bytes=1024 * 1024
        )
    assert list(scratch.iterdir()) == []

    # Oversized OID must reject cleanly instead of raising int_max_str_digits ValueError.
    long_oid = b"\x2a" + b"\x81" * 100 + b"\x01"
    with pytest.raises(ipa_common.BinaryRejected, match="corrupt_binary"):
        ipa_common._decode_oid(long_oid)
    # X.509 summary swallows BinaryRejected and preserves sha256.
    bad_cert = _der_tlv(0x30, _der_tlv(0x30, b"\x00" * 4))
    assert len(ipa_common.parse_x509_cert_summary(bad_cert)["sha256"]) == 64


def test_analyze_ios_skips_non_printable_framework_preserves_weak_ats_and_plus_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    analyze_ios = _load_binary_native_module(
        monkeypatch, "binary_native_analyze_ios", "analyze_ios.py"
    )
    signatures = _load_binary_native_module(
        monkeypatch, "binary_native_signatures", "signatures.py"
    )

    # Non-printable framework name is skipped in both analyze_ios and signatures.
    ipa_path = tmp_path / "ctrl.ipa"
    with zipfile.ZipFile(ipa_path, "w") as zf:
        zf.writestr("Payload/App.app/Frameworks/\x07.framework/Info.plist", b"")
    with zipfile.ZipFile(ipa_path, "r") as zf:
        by_name = {info.filename: info for info in zf.infolist() if not info.is_dir()}
        assert analyze_ios._collect_framework_entries(zf, by_name, "Payload/App.app") == []
    assert (
        signatures.extract_components_from_frameworks(
            [{"name": "\x07", "evidence": "Frameworks/bad/Info.plist"}]
        )
        == []
    )

    # ATS preserves fine-grained override presence even when False, and keeps weak domains on cap.
    exceptions = {f"a{i:02d}-benign.example": {"NSIncludesSubdomains": True} for i in range(55)}
    exceptions["zz-weak.example"] = {"NSExceptionAllowsInsecureHTTPLoads": True}
    ats = analyze_ios._extract_ats(
        {
            "NSAppTransportSecurity": {
                "NSAllowsArbitraryLoads": True,
                "NSAllowsLocalNetworking": False,
                "NSExceptionDomains": exceptions,
            }
        }
    )
    assert ats["has_fine_grained_override"] is True
    assert ats["allows_local_networking"] is False
    assert ats["exception_domains_truncated"] is True
    assert len(ats["exception_domains"]) == analyze_ios.MAX_EXCEPTION_DOMAINS
    assert any(d["domain"] == "zz-weak.example" for d in ats["exception_domains"])

    # Associated domain mode supports '+' (Apple's developer+managed).
    parsed = analyze_ios._parse_associated_domain(
        "applinks:app.acme.example?mode=developer+managed"
    )
    assert parsed is not None
    assert parsed["mode"] == "developer+managed"


def test_binary_native_rejects_apk_lib_ratio_bomb_and_path_traversal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    analyze = _load_binary_native_analyze(monkeypatch)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setenv("TMPDIR", str(scratch))
    # Traversal entry outside lib/<abi>/<name>.so is ignored; valid non-ELF .so skipped cleanly.
    apk_path = tmp_path / "weird.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
        zf.writestr("lib/../evil.so", b"\x7fELF")
        zf.writestr("lib/arm64-v8a/not_elf.so", b"not-an-elf")
    res = analyze.analyze_binary(apk_path)
    assert res["format"] == "apk"
    assert res["slices"] == []
    assert list(scratch.iterdir()) == []

    # Ratio bomb (>100:1 after 1 MiB) in lib/<abi>/*.so is rejected with ratio_cap.
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
        zf.writestr("lib/arm64-v8a/libbomb.so", b"\x00" * (2 * 1024 * 1024))
    bomb_path = tmp_path / "bomb.apk"
    bomb_path.write_bytes(bomb_buf.getvalue())
    with pytest.raises(analyze.BinaryRejected, match="ratio_cap"):
        analyze.analyze_binary(bomb_path)
    assert list(scratch.iterdir()) == []


class _FakeXmlElem:
    def __init__(
        self,
        tag: str,
        attrs: dict[str, str] | None = None,
        children: list["_FakeXmlElem"] | None = None,
    ) -> None:
        self.tag = tag
        self.attrib = attrs or {}
        self.children = children or []

    def get(self, key: str, default: str | None = None) -> str | None:
        return self.attrib.get(key, default)

    def find(self, tag: str) -> "_FakeXmlElem | None":
        return next((child for child in self.children if child.tag == tag), None)

    def findall(self, tag: str) -> list["_FakeXmlElem"]:
        return [child for child in self.children if child.tag == tag]


def _load_binary_android_analyze(
    monkeypatch: pytest.MonkeyPatch, *, apk_cls: type[object] = object
) -> object:
    stub_mods = (
        "androguard",
        "androguard.core",
        "androguard.core.apk",
        "androguard.core.axml",
        "asn1crypto",
        "asn1crypto.x509",
        "lxml",
        "lxml.etree",
        "loguru",
    )
    for mod_name in stub_mods:
        stub = ModuleType(mod_name)
        if mod_name == "loguru":
            stub.logger = SimpleNamespace(remove=lambda: None)  # type: ignore[attr-defined]
        if mod_name == "androguard.core.apk":
            stub.APK = apk_cls  # type: ignore[attr-defined]
        if mod_name == "androguard.core.axml":
            stub.AXMLPrinter = object  # type: ignore[attr-defined]
        if mod_name == "asn1crypto":
            stub.x509 = SimpleNamespace(Certificate=object)  # type: ignore[attr-defined]
        if mod_name == "lxml":
            stub.etree = SimpleNamespace(  # type: ignore[attr-defined]
                _Element=object,
                XMLParser=object,
                fromstring=lambda *a, **k: None,
            )
        monkeypatch.setitem(sys.modules, mod_name, stub)
    spec = importlib.util.spec_from_file_location(
        "binary_android_analyze", IMAGES / "binary-android" / "analyze.py"
    )
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_binary_android_rejects_xxe_doctype_in_plain_xml_nsc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod: object = _load_binary_android_analyze(monkeypatch)

    with pytest.raises(mod.BinaryRejected, match="corrupt_binary"):  # type: ignore[attr-defined]
        mod._parse_xml_bytes(  # type: ignore[attr-defined]
            b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            b"<network-security-config/>"
        )


def test_binary_android_disabled_application_emits_no_exported_components(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod: object = _load_binary_android_analyze(monkeypatch)
    ns = mod.ANDROID_NS  # type: ignore[attr-defined]

    def _manifest(app_enabled: str) -> _FakeXmlElem:
        link_data = _FakeXmlElem("data", {f"{ns}scheme": "https", f"{ns}host": "app.acme.example"})
        flt = _FakeXmlElem("intent-filter", children=[link_data])
        svc = _FakeXmlElem(
            "service", {f"{ns}name": ".SyncService", f"{ns}exported": "true"}, children=[flt]
        )
        prov = _FakeXmlElem(
            "provider",
            {f"{ns}name": ".DataProvider", f"{ns}enabled": "true", f"{ns}exported": "true"},
        )
        app = _FakeXmlElem("application", {f"{ns}enabled": app_enabled}, children=[svc, prov])
        return _FakeXmlElem("manifest", children=[app])

    disabled_res = mod._extract_components_and_links(  # type: ignore[attr-defined]
        _manifest("false"),
        package="com.acme.app",
        min_sdk=26,
        target_sdk=34,
        app_permission=None,
    )
    assert disabled_res == ([], False, [], False)

    enabled_res = mod._extract_components_and_links(  # type: ignore[attr-defined]
        _manifest("true"),
        package="com.acme.app",
        min_sdk=26,
        target_sdk=34,
        app_permission=None,
    )
    assert [comp["name"] for comp in enabled_res[0]] == [
        "com.acme.app.DataProvider",
        "com.acme.app.SyncService",
    ]
    assert len(enabled_res[2]) == 1


def test_binary_android_truncates_version_name_code_and_scheme_to_contract_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ns = "{http://schemas.android.com/apk/res/android}"
    long_scheme = "s" * 200
    long_version_name = "v" * 200
    long_version_code = "9" * 100
    manifest = _FakeXmlElem(
        "manifest",
        children=[
            _FakeXmlElem(
                "application",
                {f"{ns}debuggable": "true"},
                children=[
                    _FakeXmlElem(
                        "activity",
                        {f"{ns}name": ".DeepActivity", f"{ns}exported": "true"},
                        children=[
                            _FakeXmlElem(
                                "intent-filter",
                                children=[
                                    _FakeXmlElem(
                                        "data",
                                        {f"{ns}scheme": long_scheme, f"{ns}host": "app.acme.org"},
                                    )
                                ],
                            )
                        ],
                    )
                ],
            )
        ],
    )

    class _StubAPK:
        def __init__(self, _path: str) -> None:
            pass

        def is_valid_APK(self) -> bool:
            return True

        def get_android_manifest_xml(self) -> _FakeXmlElem:
            return manifest

        def get_package(self) -> str:
            return "com.acme.longmeta"

        def get_androidversion_code(self) -> str:
            return long_version_code

        def get_androidversion_name(self) -> str:
            return long_version_name

        def get_min_sdk_version(self) -> str:
            return "26"

        def get_target_sdk_version(self) -> str:
            return "34"

        def get_effective_target_sdk_version(self) -> int:
            return 34

        def get_permissions(self) -> list[str]:
            return ["android.permission.INTERNET"]

        def get_details_permissions(self) -> dict[str, list[str]]:
            return {}

        def is_signed_v1(self) -> bool:
            return False

        def is_signed_v2(self) -> bool:
            return True

        def is_signed_v3(self) -> bool:
            return False

        def is_signed_v31(self) -> bool:
            return False

        def get_certificates(self) -> list[object]:
            return []

        def get_certificates_v1(self) -> list[object]:
            return []

        def get_certificates_v2(self) -> list[object]:
            return []

        def get_certificates_v3(self) -> list[object]:
            return []

        def get_certificates_v31(self) -> list[object]:
            return []

    mod: object = _load_binary_android_analyze(monkeypatch, apk_cls=_StubAPK)
    apk_path = tmp_path / "longmeta.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"placeholder")

    result = mod.analyze_apk(apk_path)  # type: ignore[attr-defined]
    assert len(result["android"]["version_name"]) == 128
    assert len(result["android"]["version_code"]) == 64
    assert len(result["android"]["deep_links"][0]["scheme"]) == 64

    parsed = parse_binary_android_output(
        SandboxResult(0, json.dumps(result).encode()),
        target=AssetRef(type=AssetType.BINARY, value="sha256:" + "a" * 64),
    )
    assert any(f.rule_id == "binary.android.debuggable" for f in parsed.findings)


def test_gitleaks_image_matches_base_runs_as_sandbox_user_and_pins_release() -> None:
    image_dir = IMAGES / "gitleaks"
    dockerfile = (image_dir / "Dockerfile").read_text()
    app_base = FROM_LINE.findall((ROOT / "Dockerfile").read_text())[0]

    assert FROM_LINE.findall(dockerfile) == [app_base]
    assert re.findall(r"^USER\s+(\S+)", dockerfile, re.MULTILINE) == [SANDBOX_USER]
    assert "TMPDIR=/scratch" in dockerfile
    assert "ARG GITLEAKS_VERSION=8.30.1" in dockerfile
    pins = re.findall(r"'(amd64|arm64)': \('(\w+)', '([0-9a-f]{64})'\)", dockerfile)
    assert [(target, archive) for target, archive, _ in pins] == [
        ("amd64", "x64"),
        ("arm64", "arm64"),
    ]
    assert len({digest for _, _, digest in pins}) == 2
    assert (image_dir / "gitleaks.toml").is_file()
    assert (image_dir / "gitleaksignore").is_file()
    assert (image_dir / "gitleaksignore").read_text() == ""
    assert (image_dir / "LICENSE-GITLEAKS.txt").is_file()
    notice = (ROOT / "NOTICE").read_text()
    assert "gitleaks 8.30.1" in notice
    assert "MIT" in notice


def test_osv_scanner_image_matches_base_runs_as_sandbox_user_and_pins_release() -> None:
    image_dir = IMAGES / "osv-scanner"
    dockerfile = (image_dir / "Dockerfile").read_text()
    app_base = FROM_LINE.findall((ROOT / "Dockerfile").read_text())[0]

    assert FROM_LINE.findall(dockerfile) == [app_base]
    assert re.findall(r"^USER\s+(\S+)", dockerfile, re.MULTILINE) == [SANDBOX_USER]
    assert "TMPDIR=/scratch" in dockerfile
    assert "ARG OSV_SCANNER_VERSION=2.7.1" in dockerfile
    assert "ARG OSV_SCANNER_SHA256_AMD64=" in dockerfile
    assert "ARG OSV_SCANNER_SHA256_ARM64=" in dockerfile
    assert (image_dir / "LICENSE-OSV-SCANNER.txt").is_file()
    notice = (ROOT / "NOTICE").read_text()
    assert "osv-scanner 2.7.1" in notice
    assert "Apache-2.0" in notice
    assert "osv.dev" in notice


def test_trivy_image_matches_base_runs_as_sandbox_user_and_pins_release() -> None:
    image_dir = IMAGES / "trivy"
    dockerfile = (image_dir / "Dockerfile").read_text()
    app_base = FROM_LINE.findall((ROOT / "Dockerfile").read_text())[0]

    assert FROM_LINE.findall(dockerfile) == [app_base]
    assert re.findall(r"^USER\s+(\S+)", dockerfile, re.MULTILINE) == [SANDBOX_USER]
    assert "TMPDIR=/scratch" in dockerfile
    assert "ARG TRIVY_VERSION=0.76.2" in dockerfile
    assert "ARG TRIVY_SHA256_AMD64=" in dockerfile
    assert "ARG TRIVY_SHA256_ARM64=" in dockerfile
    assert (image_dir / "LICENSE-TRIVY.txt").is_file()
    notice = (ROOT / "NOTICE").read_text()
    assert "Trivy 0.76.2" in notice
    assert "Apache-2.0" in notice


def test_opengrep_image_matches_base_runs_as_sandbox_user_and_pins_release() -> None:
    image_dir = IMAGES / "opengrep"
    dockerfile = (image_dir / "Dockerfile").read_text()
    app_base = FROM_LINE.findall((ROOT / "Dockerfile").read_text())[0]

    assert FROM_LINE.findall(dockerfile) == [app_base]
    assert re.findall(r"^USER\s+(\S+)", dockerfile, re.MULTILINE) == [SANDBOX_USER]
    assert "TMPDIR=/scratch" in dockerfile
    assert "ARG OPENGREP_VERSION=2.0.0" in dockerfile
    assert "ARG OPENGREP_SHA256_AMD64=" in dockerfile
    assert "ARG OPENGREP_SHA256_ARM64=" in dockerfile
    assert (image_dir / "LICENSE-OPENGREP.txt").is_file()
    rules = sorted((image_dir / "rules").glob("*.yaml"))
    assert len(rules) == 5
    notice = (ROOT / "NOTICE").read_text()
    assert "Opengrep 2.0.0" in notice
    assert "LGPL-2.1" in notice


def test_repo_verify_image_matches_base_and_runs_as_sandbox_user() -> None:
    image_dir = IMAGES / "repo-verify"
    dockerfile = (image_dir / "Dockerfile").read_text()
    app_base = FROM_LINE.findall((ROOT / "Dockerfile").read_text())[0]

    assert FROM_LINE.findall(dockerfile) == [app_base]
    assert re.findall(r"^USER\s+(\S+)", dockerfile, re.MULTILINE) == [SANDBOX_USER]
    assert "TMPDIR=/scratch" in dockerfile
    assert "COPY --chmod=0755 src/attacksurf/sandbox_tools/" in dockerfile


def test_binary_native_collect_rpaths_flags_unsafe_entries_past_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    analyze = _load_binary_native_analyze(monkeypatch)
    benign_rpath = [f"/opt/lib{i}" for i in range(55)]
    benign_runpath = [f"/usr/lib/app{i}" for i in range(55)]

    rpath, runpath, unsafe = analyze._collect_rpaths(
        [*benign_rpath, "/tmp/evil"],  # noqa: S108 (unsafe RPATH fixture)
        [*benign_runpath, "./rel", ""],
    )

    assert len(rpath) == analyze.MAX_RPATH_ENTRIES
    assert len(runpath) == analyze.MAX_RPATH_ENTRIES
    assert unsafe == ["/tmp/evil", "./rel", ""]  # noqa: S108 (unsafe RPATH assertion)


def test_binary_native_collect_rpaths_flags_long_traversal_and_caps_unsafe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    analyze = _load_binary_native_analyze(monkeypatch)
    long_traversal = "/opt/" + ("a" * 300) + "/.."
    many_unsafe = [f"/tmp/evil-{i}" for i in range(60)]  # noqa: S108 (unsafe RPATH fixture)

    _, _, unsafe = analyze._collect_rpaths([long_traversal], [])
    assert len(unsafe) == 1

    _, _, capped_unsafe = analyze._collect_rpaths(many_unsafe, [])
    assert len(capped_unsafe) == analyze.MAX_RPATH_ENTRIES


def test_binary_native_collect_rpaths_normalizes_separators_and_dots(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    analyze = _load_binary_native_analyze(monkeypatch)
    entries = [
        "//tmp",
        "///tmp/sub",
        "/var//tmp",
        "/dev//shm/lib",
        "/var/./tmp",
        "/./tmp",
        "/opt/lib",
        "/tmp2",  # noqa: S108 (safe prefix boundary test fixture)
        "$ORIGIN//lib",
    ]

    rpath, _, unsafe = analyze._collect_rpaths(entries, [])

    assert rpath == entries
    assert unsafe == [
        "//tmp",
        "///tmp/sub",
        "/var//tmp",
        "/dev//shm/lib",
        "/var/./tmp",
        "/./tmp",
    ]

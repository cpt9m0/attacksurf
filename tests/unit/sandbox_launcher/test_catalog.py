"""The analyzer catalog: fixed commands and limits, joined to image digests from the lock."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from attacksurf.sandbox_launcher import catalog
from attacksurf.sandbox_launcher.catalog import (
    CATALOG,
    FIXTURE_SPECS,
    AnalyzerSpec,
    SandboxLimits,
    load_catalog,
)
from attacksurf.sandbox_launcher.runner import KILL_GRACE_SECONDS
from attacksurf.sandbox_proxy import policy
from attacksurf.scanners.registry import MAX_TIMEOUT_SECONDS

ROOT = Path(__file__).resolve().parents[3]
FIXTURE_DIR = ROOT / "sandbox" / "images" / "fixture"
FIXTURE_PYTHON = "/usr/local/bin/python"
FIXTURE_PROBE = "/opt/fixture/probe.py"
DIGEST = "ghcr.io/acme/echo@sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64
SPEC = AnalyzerSpec(name="echo", command=("/analyze", "/input"))
CEILINGS = {
    "nano_cpus": policy.MAX_NANO_CPUS,
    "memory_bytes": policy.MAX_MEMORY_BYTES,
    "pids": policy.MAX_PIDS,
    "scratch_bytes": policy.MAX_SCRATCH_BYTES,
    "open_files": policy.MAX_OPEN_FILES,
    "file_bytes": policy.MAX_FILE_BYTES,
}
BAD_LOCKS = [
    "not json",
    "[]",
    '"text"',
    json.dumps({"echo": 5}),
    json.dumps({"echo": "ghcr.io/acme/echo:latest"}),
    json.dumps({"echo": "sha256:" + "a" * 63}),
    json.dumps({"echo": "sha256:" + "A" * 64}),
]
GOOD_LOCKS = [
    "{}",
    json.dumps({"echo": DIGEST}),
    json.dumps({"echo": DIGEST, "other": OTHER_DIGEST}),
]


def write_lock(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "sandbox-images.lock"
    path.write_text(content)
    return path


def test_catalog_contains_all_production_analyzers_with_bounded_wall_times() -> None:
    assert [spec.name for spec in CATALOG] == [
        "binary-android",
        "binary-android-sdks",
        "binary-ios",
        "binary-native",
        "binary-secrets",
        "gitleaks",
        "osv-scanner",
        "trivy",
        "opengrep",
        "repo-verify",
    ]
    android = CATALOG[0]
    assert android.command == (
        "/usr/local/bin/python",
        "/opt/binary-android/analyze.py",
        "/input/artifact",
    )
    assert android.wall_time_seconds == 120
    assert android.limits == SandboxLimits()

    android_sdks = CATALOG[1]
    assert android_sdks.image_key == "osv-scanner"
    assert android_sdks.command == (
        "/usr/local/bin/python",
        "-I",
        "-m",
        "attacksurf.sandbox_tools.android_sdks",
        "/input/artifact",
    )
    assert android_sdks.wall_time_seconds == 180
    assert android_sdks.limits == SandboxLimits()

    ios = CATALOG[2]
    assert ios.image_key == "binary-native"
    assert ios.command == (
        "/usr/local/bin/python",
        "/opt/binary-native/analyze_ios.py",
        "/input/artifact",
    )
    assert ios.wall_time_seconds == 120
    assert ios.limits == SandboxLimits()

    native = CATALOG[3]
    assert native.command == (
        "/usr/local/bin/python",
        "/opt/binary-native/analyze.py",
        "/input/artifact",
    )
    assert native.wall_time_seconds == 120
    assert native.limits == SandboxLimits()

    binary_secrets = CATALOG[4]
    assert binary_secrets.image_key == "gitleaks"
    assert binary_secrets.command == (
        "/usr/local/bin/python",
        "-I",
        "-m",
        "attacksurf.sandbox_tools.binary_secrets",
        "/input/artifact",
    )
    assert binary_secrets.wall_time_seconds == 180
    assert binary_secrets.limits == SandboxLimits()

    gitleaks = CATALOG[5]
    assert gitleaks.command == (
        "/usr/local/bin/python",
        "-I",
        "-m",
        "attacksurf.sandbox_tools.secrets",
        "/input/artifact",
    )
    assert gitleaks.wall_time_seconds == 180
    assert gitleaks.limits == SandboxLimits()

    osv = CATALOG[6]
    assert osv.command == (
        "/usr/local/bin/python",
        "-I",
        "-m",
        "attacksurf.sandbox_tools.deps",
        "/input/artifact",
    )
    assert osv.wall_time_seconds == 180
    assert osv.limits == SandboxLimits()

    trivy = CATALOG[7]
    assert trivy.command == (
        "/usr/local/bin/python",
        "-I",
        "-m",
        "attacksurf.sandbox_tools.config",
        "/input/artifact",
    )
    assert trivy.wall_time_seconds == 180
    assert trivy.limits == SandboxLimits()

    opengrep = CATALOG[8]
    assert opengrep.command == (
        "/usr/local/bin/python",
        "-I",
        "-m",
        "attacksurf.sandbox_tools.sast",
        "/input/artifact",
    )
    assert opengrep.wall_time_seconds == 180
    assert opengrep.limits == SandboxLimits()


def test_every_catalog_wall_time_plus_grace_fits_scanner_ceiling() -> None:
    for spec in CATALOG:
        assert spec.wall_time_seconds is not None
        assert spec.wall_time_seconds + KILL_GRACE_SECONDS <= MAX_TIMEOUT_SECONDS


def test_the_committed_images_lock_resolves_every_production_analyzer() -> None:
    path = ROOT / "sandbox-images.lock"
    pins = json.loads(path.read_text())
    assert set(pins) == {spec.image_key or spec.name for spec in CATALOG}
    expected = {spec.name: pins[spec.image_key or spec.name] for spec in CATALOG}
    assert {name: analyzer.image for name, analyzer in load_catalog(path).items()} == expected


def test_catalog_has_no_fixture_analyzer() -> None:
    assert not [spec.name for spec in CATALOG if spec.name.startswith("fixture-")]


def test_the_committed_images_lock_names_no_fixture() -> None:
    names = json.loads((ROOT / "sandbox-images.lock").read_text())

    assert not [name for name in names if name.startswith("fixture-")]


def test_fixture_specs_run_the_probe_with_one_mode_each() -> None:
    assert [spec.name for spec in FIXTURE_SPECS] == [
        "fixture-ok",
        "fixture-probe",
        "fixture-sleep",
        "fixture-flood",
    ]
    for spec in FIXTURE_SPECS:
        mode = spec.name.removeprefix("fixture-")
        assert spec.command == (FIXTURE_PYTHON, FIXTURE_PROBE, mode)


def test_fixture_specs_use_the_default_limits() -> None:
    # The wall time and the output cap must be what stops `sleep` and `flood`, not a tight limit.
    assert all(spec.limits == SandboxLimits() for spec in FIXTURE_SPECS)


def test_fixture_specs_do_not_clash_with_the_catalog(tmp_path: Path) -> None:
    lock = write_lock(tmp_path, json.dumps({spec.name: OTHER_DIGEST for spec in FIXTURE_SPECS}))

    analyzers = load_catalog(lock, CATALOG + FIXTURE_SPECS)

    assert set(analyzers) == {spec.name for spec in FIXTURE_SPECS}


def test_fixture_specs_cover_every_probe_mode() -> None:
    # The probe prints its own mode list when it is run without one.
    command = [sys.executable, "-I", "-S", str(FIXTURE_DIR / "probe.py")]
    result = subprocess.run(command, check=False, capture_output=True, text=True)  # noqa: S603

    match = re.search(r"\{([a-z|]+)\}", result.stderr)
    assert match, result.stderr
    assert {spec.name.removeprefix("fixture-") for spec in FIXTURE_SPECS} == set(
        match.group(1).split("|")
    )


def test_fixture_probe_path_matches_the_image() -> None:
    dockerfile = (FIXTURE_DIR / "Dockerfile").read_text()

    assert re.search(
        rf"^COPY\s+\S+\s+sandbox/images/fixture/probe\.py\s+{re.escape(FIXTURE_PROBE)}$",
        dockerfile,
        re.M,
    )


def test_load_catalog_with_no_specs_returns_nothing(tmp_path: Path) -> None:
    assert load_catalog(write_lock(tmp_path, json.dumps({"echo": DIGEST}))) == {}


def test_load_catalog_joins_a_spec_to_its_lock_digest(tmp_path: Path) -> None:
    lock = write_lock(tmp_path, json.dumps({"echo": DIGEST}))

    analyzers = load_catalog(lock, (SPEC,))

    assert analyzers["echo"].spec == SPEC
    assert analyzers["echo"].image == DIGEST


def test_load_catalog_leaves_out_a_spec_missing_from_the_lock(tmp_path: Path) -> None:
    lock = write_lock(tmp_path, json.dumps({"other": OTHER_DIGEST}))

    assert load_catalog(lock, (SPEC,)) == {}


def test_load_catalog_ignores_a_lock_entry_without_a_spec(tmp_path: Path) -> None:
    lock = write_lock(tmp_path, json.dumps({"echo": DIGEST, "other": OTHER_DIGEST}))

    assert set(load_catalog(lock, (SPEC,))) == {"echo"}


def test_load_catalog_rejects_duplicate_spec_names(tmp_path: Path) -> None:
    lock = write_lock(tmp_path, json.dumps({"echo": DIGEST}))

    with pytest.raises(ValueError, match="duplicate"):
        load_catalog(lock, (SPEC, SPEC))


@pytest.mark.parametrize("content", BAD_LOCKS)
def test_load_catalog_rejects_a_malformed_lock_without_echoing_it(
    tmp_path: Path, content: str
) -> None:
    with pytest.raises(ValueError, match=r"^invalid images lock$"):
        load_catalog(write_lock(tmp_path, content), (SPEC,))


def test_load_catalog_lets_a_missing_lock_file_fail_startup(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_catalog(tmp_path / "missing.lock", (SPEC,))


@pytest.mark.parametrize("content", BAD_LOCKS)
def test_load_catalog_and_proxy_reject_the_same_locks(tmp_path: Path, content: str) -> None:
    lock = write_lock(tmp_path, content)

    with pytest.raises(ValueError, match="invalid images lock"):
        policy.load_images(lock)
    with pytest.raises(ValueError, match="invalid images lock"):
        load_catalog(lock, (SPEC,))


@pytest.mark.parametrize("content", GOOD_LOCKS)
def test_load_catalog_and_proxy_accept_the_same_locks(tmp_path: Path, content: str) -> None:
    lock = write_lock(tmp_path, content)

    digests, _ = policy.load_images(lock)
    assert digests == frozenset(json.loads(content).values())
    load_catalog(lock, (SPEC,))


def test_default_limits_match_the_adr_table() -> None:
    limits = SandboxLimits()

    assert limits.nano_cpus == 1_000_000_000
    assert limits.memory_bytes == 1024**3
    assert limits.pids == 256
    assert limits.scratch_bytes == 1024**3
    assert limits.open_files == 1024
    assert limits.file_bytes == 1024**3


def test_launcher_ceilings_match_the_proxy_ceilings() -> None:
    for field, ceiling in CEILINGS.items():
        assert catalog.LIMIT_CEILINGS[field] == ceiling
    assert set(catalog.LIMIT_CEILINGS) == set(CEILINGS)


@pytest.mark.parametrize("field", CEILINGS)
def test_limits_accept_exactly_the_ceiling(field: str) -> None:
    assert getattr(SandboxLimits(**{field: CEILINGS[field]}), field) == CEILINGS[field]


@pytest.mark.parametrize("field", CEILINGS)
@pytest.mark.parametrize("delta", ["zero", "negative", "bool", "above", "float"])
def test_limits_reject_invalid_values(field: str, delta: str) -> None:
    value = {
        "zero": 0,
        "negative": -1,
        "bool": True,
        "above": CEILINGS[field] + 1,
        "float": 1.5,
    }[delta]

    with pytest.raises(ValueError, match=field):
        SandboxLimits(**{field: value})


@pytest.mark.parametrize("name", ["Echo", "1echo", "../x", "", "a" * 64, "ec ho", "echo_x"])
def test_spec_rejects_a_bad_name(name: str) -> None:
    with pytest.raises(ValueError, match="name"):
        AnalyzerSpec(name=name, command=("/analyze",))


def test_spec_rejects_a_bad_image_key() -> None:
    with pytest.raises(ValueError, match="image_key"):
        AnalyzerSpec(name="echo", command=("/analyze",), image_key="../bad")


@pytest.mark.parametrize("command", [(), ("",), ("/analyze", "")])
def test_spec_rejects_an_empty_command(command: tuple[str, ...]) -> None:
    with pytest.raises(ValueError, match="command"):
        AnalyzerSpec(name="echo", command=command)


def test_spec_rejects_non_string_command_items() -> None:
    with pytest.raises(ValueError, match="command"):
        AnalyzerSpec(name="echo", command=("/analyze", 3))  # type: ignore[arg-type]


@pytest.mark.parametrize("bad_wall", [0, -1, True, 841])
def test_spec_rejects_out_of_bounds_wall_time(bad_wall: object) -> None:
    with pytest.raises(ValueError, match="wall_time_seconds"):
        AnalyzerSpec(name="echo", command=("/analyze",), wall_time_seconds=bad_wall)  # type: ignore[arg-type]

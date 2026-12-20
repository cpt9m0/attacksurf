"""The fixed menu of analyzers (ADR 0016, 0018): what each one runs, its limits and its image.

The caller names an analyzer and nothing else. The command and limits are code, reviewed with the
analyzer; the image digest comes from `sandbox-images.lock`, built in CI. An analyzer needs both
to be runnable, so one missing from the lock, or from the code, is simply unavailable.

The launcher never imports `sandbox_proxy`, so the lock format and hard ceilings are copied from
`sandbox_proxy/policy.py`; unit tests keep the copies in step.
"""

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, fields
from pathlib import Path

ANALYZER_NAME = re.compile(r"[a-z][a-z0-9-]{0,62}")
MAX_WALL_TIME_SECONDS = 840

_DIGEST = re.compile(r"([^@\s:]+(:\d+)?(/[^@\s:]+)*@)?sha256:[0-9a-f]{64}")

# The proxy's hard ceilings: a create body above any of them is refused there.
LIMIT_CEILINGS = {
    "nano_cpus": 4_000_000_000,
    "memory_bytes": 8 * 1024**3,
    "pids": 1024,
    "scratch_bytes": 8 * 1024**3,
    "open_files": 4096,
    "file_bytes": 8 * 1024**3,
}


@dataclass(frozen=True)
class SandboxLimits:
    """Per-run resource limits; defaults are the ADR 0016 table."""

    nano_cpus: int = 1_000_000_000
    memory_bytes: int = 1024**3
    pids: int = 256
    scratch_bytes: int = 1024**3
    open_files: int = 1024
    file_bytes: int = 1024**3

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            valid = (
                isinstance(value, int)
                and not isinstance(value, bool)
                and 0 < value <= LIMIT_CEILINGS[field.name]
            )
            if not valid:
                raise ValueError(f"{field.name} is out of bounds")


@dataclass(frozen=True)
class AnalyzerSpec:
    """One analyzer's fixed command (the sandbox `Cmd`) and limits."""

    name: str
    command: tuple[str, ...]
    limits: SandboxLimits = SandboxLimits()
    wall_time_seconds: int | None = None
    image_key: str | None = None

    def __post_init__(self) -> None:
        if not ANALYZER_NAME.fullmatch(self.name):
            raise ValueError("analyzer name is not allowed")
        if self.image_key is not None and not ANALYZER_NAME.fullmatch(self.image_key):
            raise ValueError("analyzer image_key is not allowed")
        command = self.command
        if not command or not all(isinstance(item, str) and item for item in command):
            raise ValueError("analyzer command must be a non-empty list of non-empty strings")
        if self.wall_time_seconds is not None and (
            isinstance(self.wall_time_seconds, bool)
            or not isinstance(self.wall_time_seconds, int)
            or not 0 < self.wall_time_seconds <= MAX_WALL_TIME_SECONDS
        ):
            raise ValueError("wall_time_seconds is out of bounds")


@dataclass(frozen=True)
class Analyzer:
    """A runnable analyzer: its spec plus the image digest reference from the lock."""

    spec: AnalyzerSpec
    image: str


CATALOG: tuple[AnalyzerSpec, ...] = (
    AnalyzerSpec(
        name="binary-android",
        command=("/usr/local/bin/python", "/opt/binary-android/analyze.py", "/input/artifact"),
        wall_time_seconds=120,
    ),
    AnalyzerSpec(
        name="binary-android-sdks",
        image_key="osv-scanner",
        command=(
            "/usr/local/bin/python",
            "-I",
            "-m",
            "attacksurf.sandbox_tools.android_sdks",
            "/input/artifact",
        ),
        wall_time_seconds=180,
    ),
    AnalyzerSpec(
        name="binary-ios",
        image_key="binary-native",
        command=("/usr/local/bin/python", "/opt/binary-native/analyze_ios.py", "/input/artifact"),
        wall_time_seconds=120,
    ),
    AnalyzerSpec(
        name="binary-native",
        command=("/usr/local/bin/python", "/opt/binary-native/analyze.py", "/input/artifact"),
        wall_time_seconds=120,
    ),
    AnalyzerSpec(
        name="binary-secrets",
        image_key="gitleaks",
        command=(
            "/usr/local/bin/python",
            "-I",
            "-m",
            "attacksurf.sandbox_tools.binary_secrets",
            "/input/artifact",
        ),
        wall_time_seconds=180,
    ),
    AnalyzerSpec(
        name="gitleaks",
        command=(
            "/usr/local/bin/python",
            "-I",
            "-m",
            "attacksurf.sandbox_tools.secrets",
            "/input/artifact",
        ),
        wall_time_seconds=180,
    ),
    AnalyzerSpec(
        name="osv-scanner",
        command=(
            "/usr/local/bin/python",
            "-I",
            "-m",
            "attacksurf.sandbox_tools.deps",
            "/input/artifact",
        ),
        wall_time_seconds=180,
    ),
    AnalyzerSpec(
        name="trivy",
        command=(
            "/usr/local/bin/python",
            "-I",
            "-m",
            "attacksurf.sandbox_tools.config",
            "/input/artifact",
        ),
        wall_time_seconds=180,
    ),
    AnalyzerSpec(
        name="opengrep",
        command=(
            "/usr/local/bin/python",
            "-I",
            "-m",
            "attacksurf.sandbox_tools.sast",
            "/input/artifact",
        ),
        wall_time_seconds=180,
    ),
    AnalyzerSpec(
        name="repo-verify",
        command=(
            "/usr/local/bin/python",
            "-I",
            "-m",
            "attacksurf.sandbox_tools.verify_repo",
            "/input/artifact",
        ),
        wall_time_seconds=60,
    ),
)

# Test-only analyzers for the sandbox runtime tests (ADR 0016): one harmless image, one fixed
# command per behavior it can show. They are never part of `CATALOG`; `__main__.select_specs` adds
# them only outside prod and only when asked, and they run only if the lock names them. Default
# limits on purpose: the wall time and the output cap must be what stops `sleep` and `flood`.
_FIXTURE_PYTHON = "/usr/local/bin/python"
_FIXTURE_PROBE = "/opt/fixture/probe.py"
FIXTURE_SPECS: tuple[AnalyzerSpec, ...] = (
    AnalyzerSpec("fixture-ok", (_FIXTURE_PYTHON, _FIXTURE_PROBE, "ok")),
    AnalyzerSpec("fixture-probe", (_FIXTURE_PYTHON, _FIXTURE_PROBE, "probe")),
    AnalyzerSpec("fixture-sleep", (_FIXTURE_PYTHON, _FIXTURE_PROBE, "sleep")),
    AnalyzerSpec("fixture-flood", (_FIXTURE_PYTHON, _FIXTURE_PROBE, "flood")),
)


def load_catalog(
    lock_path: Path, specs: Sequence[AnalyzerSpec] = CATALOG
) -> Mapping[str, Analyzer]:
    """Runnable analyzers: those with both a spec and a lock entry. Everything else is dropped.

    Raises `ValueError` for a malformed lock (never echoing it) or duplicate spec names.
    """
    by_name = {spec.name: spec for spec in specs}
    if len(by_name) != len(specs):
        raise ValueError("duplicate analyzer names in the catalog")
    digests = _read_lock(lock_path)
    return {
        name: Analyzer(spec, digests[spec.image_key or name])
        for name, spec in by_name.items()
        if (spec.image_key or name) in digests
    }


def _read_lock(lock_path: Path) -> dict[str, str]:
    try:
        entries = json.loads(lock_path.read_text())
    except ValueError:
        raise ValueError("invalid images lock") from None
    if not isinstance(entries, dict):
        raise ValueError("invalid images lock")
    for digest in entries.values():
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise ValueError("invalid images lock")
    return entries

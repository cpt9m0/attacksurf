"""Secret-scan wrapper that runs inside the `gitleaks` sandbox image (ADR 0035, #212, #217).

Standard library only (ADR 0017). Extracts an untrusted archive into `/scratch/src/tree`, runs
`gitleaks dir /scratch/src` with the image's fixed config and empty ignore file, redacts every
secret to a bounded preview plus unkeyed SHA-256, and prints one contract JSON document. The raw
secret never leaves the sandbox.

The repository's own `.gitleaksignore` is applied here instead of being handed to gitleaks: its
fingerprints mark matching results `suppressed` with a reason, so they stay visible and counted
rather than silently disappearing from the report.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from attacksurf.sandbox_tools.extract import ArchiveRejected, Manifest
from attacksurf.sandbox_tools.git_pack import PackInfo, extract_repository
from attacksurf.sandbox_tools.references import extract_references

CONTRACT_VERSION = 2
HISTORY_CONTRACT_VERSION = 3
MAX_FINDINGS = 1000
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_REPORT_BYTES = 16 * 1024 * 1024
MAX_FINDING_PATH_CHARS = 512
MAX_SKIPPED_PATH_CHARS = 256
MAX_SKIPPED_SAMPLE = 50
MIN_TAIL_PREVIEW_LEN = 8
MAX_TAIL_PREVIEW_LEN = 15
RULE_RE = re.compile(r"[a-z0-9-]{1,64}")
# `.gitleaksignore` comes from the untrusted upload: a large file is ignored, never read whole.
MAX_IGNORE_BYTES = 256 * 1024
MAX_IGNORE_ENTRIES = 5000
IGNORE_FILE_NAME = ".gitleaksignore"
SUPPRESSION_REASON = "gitleaksignore"
_FULL_COMMIT_RE = re.compile(r"[0-9a-f]{40}")
_COMMIT_RE = re.compile(r"[0-9a-f]{7,64}")
_LINE_RE = re.compile(r"[1-9][0-9]{0,18}")
_MIN_FINGERPRINT_PARTS = 3  # file, rule and line at least

EXIT_OK = 0
EXIT_REJECTED = 3
EXIT_ERROR = 4

DEFAULT_SCRATCH_DIR = Path("/scratch")
DEFAULT_GITLEAKS_BIN = Path("/usr/local/bin/gitleaks")
DEFAULT_CONFIG_PATH = Path("/opt/gitleaks/gitleaks.toml")
DEFAULT_IGNORE_PATH = Path("/opt/gitleaks/gitleaksignore")
_SAFE_PATH = "/usr/local/bin:/usr/bin:/bin"


class _WrapperOutcome(Exception):
    """Control-flow exception mapping wrapper failures to `(exit_code, status, reason)`."""

    def __init__(self, exit_code: int, status: str, reason: str) -> None:
        super().__init__(reason)
        self.exit_code = exit_code
        self.status = status
        self.reason = reason

    def to_payload(self, version: int) -> tuple[int, dict[str, Any]]:
        return self.exit_code, {
            "version": version,
            "status": self.status,
            "reason": self.reason,
        }


def redact_preview(secret: str) -> str:
    """Return the ADR 0035 preview shape for `secret`, never the raw value."""
    if "PRIVATE KEY" in secret.upper() or len(secret) < MIN_TAIL_PREVIEW_LEN:
        return "[redacted]"
    if len(secret) <= MAX_TAIL_PREVIEW_LEN:
        tail = secret[-2:].replace("…", "?")
        return f"…{tail}"
    head = secret[:4].replace("…", "?")
    tail = secret[-4:].replace("…", "?")
    return f"{head}…{tail}"


def redact_path(path: str, replacements: Sequence[tuple[str, str]], max_chars: int) -> str:
    """Replace any detected secret in `path` with its preview, then bound to `max_chars`."""
    redacted = path
    for secret, preview in replacements:
        if secret in redacted:
            redacted = redacted.replace(secret, preview)
    if len(redacted) <= max_chars:
        return redacted
    return redacted[: max_chars - 1] + "…"


def _relative_tree_path(raw_file: str, tree_dir: Path) -> str:
    tree_prefix = str(tree_dir).rstrip("/") + "/"
    if raw_file.startswith(tree_prefix):
        return raw_file[len(tree_prefix) :]
    resolved_prefix = str(tree_dir.resolve()).rstrip("/") + "/"
    if raw_file.startswith(resolved_prefix):
        return raw_file[len(resolved_prefix) :]
    stripped = raw_file.removeprefix("./")
    if stripped.startswith("tree/"):
        return stripped[len("tree/") :]
    return stripped


def _valid_report_item(item: object) -> bool:
    if not isinstance(item, dict):
        return False
    rule = item.get("RuleID")
    secret = item.get("Secret")
    raw_file = item.get("File")
    start_line = item.get("StartLine")
    return (
        isinstance(rule, str)
        and RULE_RE.fullmatch(rule) is not None
        and isinstance(secret, str)
        and bool(secret)
        and isinstance(raw_file, str)
        and not isinstance(start_line, bool)
        and isinstance(start_line, int)
        and start_line >= 0
    )


def _parse_report(
    report_path: Path,
    tree_dir: Path,
    ignore_entries: frozenset[str],
    *,
    history: bool = False,
    report_bytes: int = MAX_REPORT_BYTES,
) -> tuple[list[dict[str, Any]], list[tuple[str, str]], int]:
    """Read and validate gitleaks JSON output; raises `_WrapperOutcome` on cap/format error.

    Suppression is decided on the tree-relative path before any redaction, so a path that embeds
    a secret still matches the repository's own fingerprint.
    """
    if not report_path.exists():
        return [], [], 0
    size = report_path.stat().st_size
    if size > report_bytes:
        raise _WrapperOutcome(EXIT_REJECTED, "rejected", "output_too_large")
    if size == 0:
        return [], [], 0

    try:
        parsed = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report") from exc

    if not isinstance(parsed, list):
        raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")
    if len(parsed) > MAX_FINDINGS:
        raise _WrapperOutcome(EXIT_REJECTED, "rejected", "too_many_findings")

    findings: list[dict[str, Any]] = []
    replacements_by_secret: dict[str, str] = {}
    suppressed_count = 0
    for item in parsed:
        if not _valid_report_item(item):
            raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")
        secret = str(item["Secret"])
        preview = redact_preview(secret)
        replacements_by_secret[secret] = preview
        commit = item.get("Commit") if history else None
        if history and (not isinstance(commit, str) or not _FULL_COMMIT_RE.fullmatch(commit)):
            raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")
        path = item["File"] if history else _relative_tree_path(item["File"], tree_dir)
        line = max(1, int(item["StartLine"]))
        fingerprint = f"{path}:{item['RuleID']}:{line}"
        suppressed = (f"{commit}:{fingerprint}" if history else fingerprint) in ignore_entries
        if suppressed:
            suppressed_count += 1
        findings.append(
            {
                "rule": item["RuleID"],
                "path": path,
                "line": line,
                "preview": preview,
                "sha256": hashlib.sha256(secret.encode("utf-8")).hexdigest(),
                "suppressed": suppressed,
                "suppression_reason": SUPPRESSION_REASON if suppressed else None,
            }
        )
        if history:
            findings[-1]["commit_sha"] = commit

    replacements = sorted(
        replacements_by_secret.items(), key=lambda pair: len(pair[0]), reverse=True
    )
    return findings, replacements, suppressed_count


def _tree_fingerprint(entry: str) -> str:
    first, _, rest = entry.partition(":")
    return rest if _COMMIT_RE.fullmatch(first) and rest.count(":") >= 2 else entry  # noqa: PLR2004


def _normalize_ignore_entry(raw: str, *, history: bool) -> str | None:
    """Normalize a fingerprint, retaining its commit for history matching."""
    parts = raw.strip().split(":")
    if len(parts) < _MIN_FINGERPRINT_PARTS:
        return None
    line, rule = parts[-1], parts[-2]
    if _LINE_RE.fullmatch(line) is None or RULE_RE.fullmatch(rule) is None:
        return None
    path_parts = parts[:-2]
    commit = None
    if len(path_parts) > 1 and _COMMIT_RE.fullmatch(path_parts[0]) is not None:
        commit, *path_parts = path_parts
    path = ":".join(path_parts).removeprefix("./")
    if not path or path.startswith(("/", "../")):
        return None
    fingerprint = f"{path}:{rule}:{line}"
    if history and commit is not None:
        return f"{commit}:{fingerprint}"
    return fingerprint


def read_ignore_entries(tree_dir: Path, *, history: bool = False) -> tuple[frozenset[str], bool]:
    """The repository's `.gitleaksignore` fingerprints; `(entries, ignored_file)`.

    The file is untrusted upload content, so it is only read when it is a regular file of at most
    `MAX_IGNORE_BYTES`; otherwise it is ignored as a whole (`ignored_file=True`) instead of letting
    it consume the sandbox's memory or silently hiding findings it cannot name.
    """
    path = tree_dir / IGNORE_FILE_NAME
    try:
        if path.is_symlink() or not path.is_file():
            return frozenset(), False
        if path.stat().st_size > MAX_IGNORE_BYTES:
            return frozenset(), True
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return frozenset(), False

    entries: set[str] = set()
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        normalized = _normalize_ignore_entry(stripped, history=history)
        if normalized is not None:
            entries.add(normalized)
        if len(entries) > MAX_IGNORE_ENTRIES:
            return frozenset(), True
    return frozenset(entries), False


def _extraction_summary(
    manifest: Manifest, replacements: Sequence[tuple[str, str]]
) -> dict[str, Any]:
    shown = manifest.skipped[:MAX_SKIPPED_SAMPLE]
    return {
        "format": manifest.format,
        "files": len(manifest.files),
        "total_bytes": manifest.total_bytes,
        "skipped": len(manifest.skipped),
        "skipped_sample": [
            {
                "path": redact_path(entry.path, replacements, MAX_SKIPPED_PATH_CHARS),
                "reason": entry.reason,
            }
            for entry in shown
        ],
    }


def _clean_env(scratch_dir: Path) -> dict[str, str]:
    scratch = str(scratch_dir)
    return {
        "PATH": _SAFE_PATH,
        "HOME": scratch,
        "TMPDIR": scratch,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_PROTOCOL_FROM_USER": "0",
        "LC_ALL": "C.UTF-8",
    }


def _prepare_git_history(scratch_dir: Path, artifact: Path, info: PackInfo) -> Path:
    """Index the original pack in a fresh bare repository with service-owned metadata."""
    repo = scratch_dir / "history.git"
    pack_dir = repo / "objects" / "pack"
    pack_dir.mkdir(parents=True)
    (repo / "refs").mkdir()
    (repo / "HEAD").write_text(info.head_commit + "\n", encoding="ascii")
    (repo / "config").write_text(
        "[core]\nrepositoryFormatVersion = 0\nbare = true\n[protocol]\nallow = never\n",
        encoding="ascii",
    )
    if info.shallow_commits:
        (repo / "shallow").write_text("\n".join(info.shallow_commits) + "\n", encoding="ascii")
    pack_path = pack_dir / f"pack-{info.pack_sha}.pack"
    pack_path.symlink_to(artifact.resolve())
    _run_tool(
        ["/usr/bin/git", "-C", str(repo), "index-pack", "--threads=1", str(pack_path)],
        scratch_dir,
    )
    return repo


def _run_tool(cmd: list[str], scratch_dir: Path) -> None:
    try:
        completed = subprocess.run(  # noqa: S603 (fixed tool invocation, scrubbed env)
            cmd,
            cwd=scratch_dir,
            env=_clean_env(scratch_dir),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except OSError as exc:
        raise _WrapperOutcome(EXIT_ERROR, "error", "tool_failed") from exc
    if completed.returncode != 0:
        raise _WrapperOutcome(EXIT_ERROR, "error", "tool_failed")


def _run_gitleaks(
    *,
    scratch_dir: Path,
    src_dir: Path,
    report_path: Path,
    gitleaks_bin: Path,
    config_path: Path,
    ignore_path: Path,
    history: bool = False,
) -> None:
    cmd = [
        str(gitleaks_bin),
        "git" if history else "dir",
        str(src_dir),
        "--config",
        str(config_path),
        "--gitleaks-ignore-path",
        str(ignore_path),
        "--ignore-gitleaks-allow",
        "--report-format",
        "json",
        "--report-path",
        str(report_path),
        "--exit-code",
        "0",
        "--no-banner",
    ]
    if history:
        cmd.extend(
            (
                "--log-opts",
                "--full-history --root --diff-merges=separate --no-ext-diff "
                "--no-textconv --no-renames --text HEAD --",
            )
        )
    _run_tool(cmd, scratch_dir)


def scan_archive(
    artifact: Path,
    *,
    scratch_dir: Path = DEFAULT_SCRATCH_DIR,
    gitleaks_bin: Path = DEFAULT_GITLEAKS_BIN,
    config_path: Path = DEFAULT_CONFIG_PATH,
    ignore_path: Path = DEFAULT_IGNORE_PATH,
) -> tuple[int, dict[str, Any]]:
    """Extract `artifact`, run gitleaks, and return `(exit_code, payload)`."""
    src_dir = scratch_dir / "src"
    tree_dir = src_dir / "tree"
    report_path = scratch_dir / "report.json"
    history_dir = scratch_dir / "history.git"
    version = CONTRACT_VERSION

    shutil.rmtree(src_dir, ignore_errors=True)
    shutil.rmtree(history_dir, ignore_errors=True)
    report_path.unlink(missing_ok=True)

    try:
        src_dir.mkdir(parents=True, exist_ok=True)
        try:
            manifest, pack = extract_repository(artifact, tree_dir)
        except ArchiveRejected as rejected:
            raise _WrapperOutcome(EXIT_REJECTED, "rejected", rejected.reason) from rejected

        if pack is not None:
            version = HISTORY_CONTRACT_VERSION
        ignore_entries, ignore_ignored = read_ignore_entries(tree_dir, history=pack is not None)
        tree_ignores = (
            frozenset(_tree_fingerprint(entry) for entry in ignore_entries)
            if pack is not None
            else ignore_entries
        )
        _run_gitleaks(
            scratch_dir=scratch_dir,
            src_dir=src_dir,
            report_path=report_path,
            gitleaks_bin=gitleaks_bin,
            config_path=config_path,
            ignore_path=ignore_path,
        )
        findings, replacements, suppressed_count = _parse_report(
            report_path, tree_dir, tree_ignores
        )
        if pack is not None:
            remaining = MAX_REPORT_BYTES - (
                report_path.stat().st_size if report_path.exists() else 0
            )
            report_path.unlink(missing_ok=True)
            _run_gitleaks(
                scratch_dir=scratch_dir,
                src_dir=_prepare_git_history(scratch_dir, artifact, pack),
                report_path=report_path,
                gitleaks_bin=gitleaks_bin,
                config_path=config_path,
                ignore_path=ignore_path,
                history=True,
            )
            historical, historical_replacements, historical_count = _parse_report(
                report_path, tree_dir, ignore_entries, history=True, report_bytes=remaining
            )
            findings.extend(historical)
            suppressed_count += historical_count
            replacements = sorted(
                dict(replacements + historical_replacements).items(),
                key=lambda pair: len(pair[0]),
                reverse=True,
            )
        if len(findings) > MAX_FINDINGS:
            raise _WrapperOutcome(EXIT_REJECTED, "rejected", "too_many_findings")
        for finding in findings:
            finding["path"] = redact_path(finding["path"], replacements, MAX_FINDING_PATH_CHARS)
        refs = extract_references(
            tree_dir,
            (entry.path for entry in manifest.files),
            secrets=(secret for secret, _ in replacements),
        )
        payload: dict[str, Any] = {
            "version": version,
            "status": "ok",
            "extraction": _extraction_summary(manifest, replacements),
            "findings": findings,
            "suppressed": suppressed_count,
            "references": [asdict(ref) for ref in refs],
        }
        if pack is not None:
            payload["head_commit"] = pack.head_commit
        if ignore_ignored:
            payload["ignore_file_ignored"] = True
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_OUTPUT_BYTES:
            raise _WrapperOutcome(EXIT_REJECTED, "rejected", "output_too_large")
        return EXIT_OK, payload
    except _WrapperOutcome as outcome:
        return outcome.to_payload(version)
    except OSError:
        return _WrapperOutcome(EXIT_ERROR, "error", "io_error").to_payload(version)
    finally:
        shutil.rmtree(src_dir, ignore_errors=True)
        shutil.rmtree(history_dir, ignore_errors=True)
        report_path.unlink(missing_ok=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secrets", description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--scratch", type=Path, default=DEFAULT_SCRATCH_DIR)
    parser.add_argument("--gitleaks", type=Path, default=DEFAULT_GITLEAKS_BIN)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--ignore-path", type=Path, default=DEFAULT_IGNORE_PATH)
    args = parser.parse_args(argv)

    exit_code, payload = scan_archive(
        args.artifact,
        scratch_dir=args.scratch,
        gitleaks_bin=args.gitleaks,
        config_path=args.config,
        ignore_path=args.ignore_path,
    )
    print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())

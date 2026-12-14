"""Secret and endpoint scan wrapper for binaries inside the `gitleaks` sandbox image (#103).

Standard library only (ADR 0017). Extracts bounded ASCII/UTF-16LE strings from native executables
and resources/configs from mobile packages into `/scratch/extracted`, runs `gitleaks dir`,
redacts every secret to a bounded preview plus unkeyed SHA-256, extracts endpoint references
without leaking detected secrets, and prints one Contract v1 JSON document.
"""

import argparse
import hashlib
import json
import shutil
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from attacksurf.sandbox_tools.binary_strings import (
    BinaryStringRejected,
    ExtractedSource,
    extract_binary_strings,
)
from attacksurf.sandbox_tools.references import extract_binary_references
from attacksurf.sandbox_tools.secrets import (
    DEFAULT_CONFIG_PATH,
    DEFAULT_GITLEAKS_BIN,
    DEFAULT_IGNORE_PATH,
    DEFAULT_SCRATCH_DIR,
    EXIT_ERROR,
    EXIT_OK,
    EXIT_REJECTED,
    MAX_FINDINGS,
    MAX_OUTPUT_BYTES,
    MAX_REPORT_BYTES,
    _run_gitleaks,
    _valid_report_item,
    _WrapperOutcome,
    redact_path,
    redact_preview,
)

CONTRACT_VERSION = 1
MAX_SOURCE_CHARS = 256


def _parse_binary_report(
    report_path: Path,
    extracted_dir: Path,
    source_map: dict[str, ExtractedSource],
) -> tuple[list[dict[str, Any]], list[tuple[str, str]]]:
    if not report_path.exists():
        return [], []
    size = report_path.stat().st_size
    if size > MAX_REPORT_BYTES:
        raise _WrapperOutcome(EXIT_REJECTED, "rejected", "output_too_large")
    if size == 0:
        return [], []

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
    dir_prefix = str(extracted_dir).rstrip("/") + "/"
    resolved_prefix = str(extracted_dir.resolve()).rstrip("/") + "/"

    for item in parsed:
        if not _valid_report_item(item):
            raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")
        secret = str(item["Secret"])
        preview = redact_preview(secret)
        replacements_by_secret[secret] = preview

        raw_file = str(item["File"])
        if raw_file.startswith(dir_prefix):
            file_name = raw_file[len(dir_prefix) :]
        elif raw_file.startswith(resolved_prefix):
            file_name = raw_file[len(resolved_prefix) :]
        else:
            file_name = Path(raw_file).name

        meta = source_map.get(file_name)
        if meta is None:
            raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")

        findings.append(
            {
                "rule": item["RuleID"],
                "source": meta.source,
                "encoding": meta.encoding,
                "preview": preview,
                "sha256": hashlib.sha256(secret.encode("utf-8")).hexdigest(),
            }
        )

    replacements = sorted(
        replacements_by_secret.items(), key=lambda pair: len(pair[0]), reverse=True
    )
    return findings, replacements


def scan_binary(
    artifact: Path,
    *,
    scratch_dir: Path = DEFAULT_SCRATCH_DIR,
    gitleaks_bin: Path = DEFAULT_GITLEAKS_BIN,
    config_path: Path = DEFAULT_CONFIG_PATH,
    ignore_path: Path = DEFAULT_IGNORE_PATH,
) -> tuple[int, dict[str, Any]]:
    """Extract strings from `artifact`, run gitleaks + reference extraction, return JSON."""
    extracted_dir = scratch_dir / "extracted"
    report_path = scratch_dir / "report.json"

    shutil.rmtree(extracted_dir, ignore_errors=True)
    report_path.unlink(missing_ok=True)

    try:
        extracted_dir.mkdir(parents=True, exist_ok=True)
        try:
            extraction = extract_binary_strings(artifact, extracted_dir)
        except BinaryStringRejected as rejected:
            raise _WrapperOutcome(EXIT_REJECTED, "rejected", rejected.reason) from rejected

        source_map = {src.file_name: src for src in extraction.sources}
        findings: list[dict[str, Any]] = []
        replacements: list[tuple[str, str]] = []

        if extraction.sources:
            _run_gitleaks(
                scratch_dir=scratch_dir,
                src_dir=extracted_dir,
                report_path=report_path,
                gitleaks_bin=gitleaks_bin,
                config_path=config_path,
                ignore_path=ignore_path,
            )
            findings, replacements = _parse_binary_report(report_path, extracted_dir, source_map)

        for finding in findings:
            finding["source"] = redact_path(finding["source"], replacements, MAX_SOURCE_CHARS)

        refs = extract_binary_references(
            [(extracted_dir / src.file_name, src.in_config) for src in extraction.sources],
            secrets=(secret for secret, _ in replacements),
        )
        payload: dict[str, Any] = {
            "version": CONTRACT_VERSION,
            "status": "ok",
            "format": extraction.format,
            "extraction": {
                "sources_scanned": len(extraction.sources),
                "strings_bytes": extraction.total_bytes,
                "truncated": extraction.truncated,
            },
            "findings": findings,
            "references": [asdict(ref) for ref in refs],
        }
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_OUTPUT_BYTES:
            raise _WrapperOutcome(EXIT_REJECTED, "rejected", "output_too_large")
        return EXIT_OK, payload
    except _WrapperOutcome as outcome:
        return outcome.to_payload(CONTRACT_VERSION)
    except OSError:
        return _WrapperOutcome(EXIT_ERROR, "error", "io_error").to_payload(CONTRACT_VERSION)
    finally:
        shutil.rmtree(extracted_dir, ignore_errors=True)
        report_path.unlink(missing_ok=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="binary_secrets", description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--scratch", type=Path, default=DEFAULT_SCRATCH_DIR)
    parser.add_argument("--gitleaks", type=Path, default=DEFAULT_GITLEAKS_BIN)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--ignore-path", type=Path, default=DEFAULT_IGNORE_PATH)
    args = parser.parse_args(argv)

    exit_code, payload = scan_binary(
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

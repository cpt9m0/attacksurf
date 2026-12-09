"""Strict contract parser and normalizer for `sandbox_tools/sast.py` output (#94)."""

import hashlib
import json
import re
from collections import Counter
from collections.abc import Mapping
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError, model_validator

from attacksurf.domain.findings import MAX_LOCATION_LENGTH, Confidence, EvidenceKind
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scanners import (
    MAX_ASSET_DETAILS_BYTES,
    AssetObservation,
    AssetRef,
    RawEvidence,
    RawFinding,
    ScannerError,
    ScanOutput,
)

MAX_ANALYZER_STDOUT_BYTES = 1024 * 1024
MAX_FINDINGS_PER_RULE = 50
MAX_FINDINGS_PER_REPO = 200
MAX_SKIPPED_SAMPLE = 50
MAX_SNIPPET_LINES = 10
MAX_SNIPPET_CHARS = 2000
MAX_MESSAGE_CHARS = 256
_EXIT_REJECTED = 3
_EXIT_ERROR = 4
_MIN_TAIL_PREVIEW_LEN = 8
_MAX_TAIL_PREVIEW_LEN = 15

ALLOWED_SAST_RULES = frozenset(
    {
        "code.sast.sql_injection",
        "code.sast.command_injection",
        "code.sast.template_injection",
        "code.sast.ssrf",
        "code.sast.unsafe_deserialization",
        "code.sast.path_traversal",
        "code.sast.weak_crypto",
        "code.sast.tls_verify_disabled",
        "code.sast.debug_mode",
    }
)
ALLOWED_LANGUAGES = frozenset({"python", "javascript", "typescript", "go", "java", "php"})
ENGINE_RULE_RE = re.compile(r"^[a-z0-9-]{1,64}$")
ENGINE_VERSION_RE = re.compile(r"^[0-9A-Za-z._-]{1,32}$")

_REJECTED_REASONS = frozenset(
    {
        "invalid_name",
        "unsafe_path",
        "depth_cap",
        "ratio_cap",
        "total_size_cap",
        "file_size_cap",
        "entry_count_cap",
        "duplicate_path",
        "write_failed",
        "encrypted_entry",
        "unsupported_method",
        "corrupt_archive",
        "header_mismatch",
        "unsupported_type",
        "unknown_format",
        "output_too_large",
    }
)
_ERROR_REASONS = frozenset({"io_error", "tool_failed", "invalid_report"})

# Defense-in-depth secret redaction (mirrors `sandbox_tools/sast.py` without importing it).
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
    re.IGNORECASE,
)
_PEM_ORPHAN_END_RE = re.compile(
    r"^[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_URL_CREDS_RE = re.compile(
    r"([a-z][a-z0-9+.-]*://)(?:[^/\s:@]+(?::[^/\s@]*)?|:[^/\s@]+)@",
    re.IGNORECASE,
)
_SLACK_WEBHOOK_RE = re.compile(
    r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{16,}"
)
_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:"
    r"(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|gl(?:pat|rt|dt|cbt)-[A-Za-z0-9_-]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|sk-ant-[A-Za-z0-9_-]{16,}"
    r"|sk-(?:proj-)?[A-Za-z0-9_-]{20,}"
    r")\b"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)(\bAuthorization['\"`]?\s*(?::=|=>|[:=,])\s*)"
    r'(?:"((?:Bearer|Basic|Token)\s+)((?:\\.|[^"\\\n]){8,})"'
    r"|'((?:Bearer|Basic|Token)\s+)((?:\\.|[^'\\\n]){8,})'"
    r"|`((?:Bearer|Basic|Token)\s+)((?:\\[\s\S]|[^`\\]){8,})`"
    r"|((?:Bearer|Basic|Token)\s+)([^\s'\"`,)}\]]{8,}))"
)
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(\b[a-z0-9_]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|"
    r"auth[_-]?token|private[_-]?key|client[_-]?secret|db[_-]?pass)[a-z0-9_]*"
    r"['\"`]?"
    # A declared type may sit between the name and `=`: `var password string = "..."`.
    r"(?:[ \t]+[A-Za-z_][\w.\[\]*<>]{0,40})?"
    r"\s*(?::=|=>|[:=])\s*)"
    # Python string prefixes (`r"..."`, `b"..."`, `rb"..."`) sit between `=` and the quote.
    r"(?:[rRbBuUfF]{0,2})"
    # Literal bodies are matched with non-overlapping alternatives so a long run of
    # backslashes cannot backtrack exponentially (`\\x` or a non-backslash, never both).
    r'(?:"{3}((?:\\[\s\S]|[^\\]){4,}?)"{3}'
    r"|'''((?:\\[\s\S]|[^\\]){4,}?)'''"
    r'|"((?:\\.|[^"\\\n]){4,})"'
    r"|'((?:\\.|[^'\\\n]){4,})'"
    r"|`((?:\\[\s\S]|[^`\\]){4,})`"
    r'|(?:"{3}|\'{3}|`)([\s\S]{4,})\Z)'
)


def _redact_preview(secret: str) -> str:
    if "PRIVATE KEY" in secret.upper() or len(secret) < _MIN_TAIL_PREVIEW_LEN:
        return "[redacted]"
    if len(secret) <= _MAX_TAIL_PREVIEW_LEN:
        tail = secret[-2:].replace("…", "?")
        return f"…{tail}"
    head = secret[:4].replace("…", "?")
    tail = secret[-4:].replace("…", "?")
    return f"{head}…{tail}"


def _redact_literal_value(value: str) -> str:
    if "\n" in value or "\r" in value:
        return "[redacted]"
    return _redact_preview(value)


def _redact_auth_header(match: re.Match[str]) -> str:
    prefix = match.group(1)
    for quote, scheme_idx, token_idx in (('"', 2, 3), ("'", 4, 5), ("`", 6, 7)):
        scheme = match.group(scheme_idx)
        if scheme is not None:
            return f"{prefix}{quote}{scheme}{_redact_literal_value(match.group(token_idx))}{quote}"
    return f"{prefix}{match.group(8)}{_redact_literal_value(match.group(9))}"


def _redact_secret_assign(match: re.Match[str]) -> str:
    prefix = match.group(1)
    for quote, value_idx in (('"""', 2), ("'''", 3), ('"', 4), ("'", 5), ("`", 6)):
        value = match.group(value_idx)
        if value is not None:
            return f"{prefix}{quote}{_redact_literal_value(value)}{quote}"
    if match.group(7) is not None:
        return f"{prefix}[redacted]"
    return match.group(0)


def redact_code_text(text: str) -> str:
    """Defense-in-depth secret redaction for snippets and paths arriving from the sandbox."""
    redacted = _PEM_BLOCK_RE.sub("[redacted]", text)
    redacted = _PEM_ORPHAN_END_RE.sub("[redacted]", redacted)
    redacted = _URL_CREDS_RE.sub(r"\1[redacted]@", redacted)
    redacted = _SLACK_WEBHOOK_RE.sub(lambda m: _redact_preview(m.group(0)), redacted)
    redacted = _KNOWN_TOKEN_RE.sub(lambda m: _redact_preview(m.group(0)), redacted)
    redacted = _AUTH_HEADER_RE.sub(_redact_auth_header, redacted)
    return _SECRET_ASSIGN_RE.sub(_redact_secret_assign, redacted)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SkippedSampleEntry(_StrictModel):
    path: str = Field(min_length=1, max_length=256)
    reason: Literal["symlink", "hardlink", "device", "fifo", "unsupported_type", "gitlink"]


class ExtractionPayload(_StrictModel):
    format: Literal["zip", "tar", "tar.gz", "tar.bz2", "tar.xz", "git_pack"]
    files: int = Field(ge=0)
    total_bytes: int = Field(ge=0)
    skipped: int = Field(ge=0)
    skipped_sample: tuple[SkippedSampleEntry, ...] = Field(max_length=MAX_SKIPPED_SAMPLE)


class SkippedFilesPayload(_StrictModel):
    vendored: int = Field(ge=0)
    minified: int = Field(ge=0)
    generated: int = Field(ge=0)
    large: int = Field(ge=0)


class SastWrapperFinding(_StrictModel):
    rule: str = Field(min_length=1, max_length=100)
    engine_rule: str = Field(pattern=ENGINE_RULE_RE.pattern)
    language: str = Field(min_length=1, max_length=32)
    path: str = Field(min_length=1, max_length=512)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    confidence: Literal["high", "medium", "low"]
    message: str = Field(min_length=1, max_length=MAX_MESSAGE_CHARS)
    snippet: str = Field(max_length=MAX_SNIPPET_CHARS)
    snippet_truncated: bool = False

    @model_validator(mode="after")
    def validate_bounds(self) -> Self:
        if self.rule not in ALLOWED_SAST_RULES:
            raise ValueError("unknown SAST rule")
        if self.language not in ALLOWED_LANGUAGES:
            raise ValueError("unsupported SAST language")
        if self.end_line < self.start_line:
            raise ValueError("end_line precedes start_line")
        if len(self.snippet.splitlines()) > MAX_SNIPPET_LINES:
            raise ValueError("snippet exceeds maximum line count")
        return self


class SastOkPayload(_StrictModel):
    version: Literal[1]
    status: Literal["ok"]
    engine: Literal["opengrep"]
    engine_version: str = Field(pattern=ENGINE_VERSION_RE.pattern)
    extraction: ExtractionPayload
    skipped_files: SkippedFilesPayload
    findings: tuple[SastWrapperFinding, ...] = Field(max_length=MAX_FINDINGS_PER_REPO)
    findings_truncated: bool
    capped_rules: tuple[str, ...] = Field(max_length=len(ALLOWED_SAST_RULES))
    scan_errors: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def validate_caps(self) -> Self:
        if any(rule not in ALLOWED_SAST_RULES for rule in self.capped_rules):
            raise ValueError("unknown capped rule")
        counts = Counter(item.rule for item in self.findings)
        if any(count > MAX_FINDINGS_PER_RULE for count in counts.values()):
            raise ValueError("per-rule finding cap exceeded")
        return self


class SastFailurePayload(_StrictModel):
    version: Literal[1]
    status: Literal["rejected", "error"]
    reason: str = Field(min_length=1, max_length=64)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _parse_contract(result: SandboxResult) -> SastOkPayload:
    if result.timed_out:
        raise ScannerError("Code SAST scan timed out.")
    if result.output_exceeded or len(result.stdout) > MAX_ANALYZER_STDOUT_BYTES:
        raise ScannerError("Code SAST analyzer output exceeded the size limit.")
    try:
        parsed = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ScannerError("Code SAST analyzer returned an invalid result.") from None
    if not isinstance(parsed, Mapping):
        raise ScannerError("Code SAST analyzer returned an invalid result.")

    status = parsed.get("status")
    if status == "ok" and result.exit_code == 0:
        try:
            return SastOkPayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Code SAST analyzer returned an invalid result.") from None
    if status == "rejected" and result.exit_code == _EXIT_REJECTED:
        try:
            failure = SastFailurePayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Code SAST analyzer returned an invalid result.") from None
        if failure.reason in _REJECTED_REASONS:
            raise ScannerError(f"Archive rejected by SAST scanner ({failure.reason}).")
    if status == "error" and result.exit_code == _EXIT_ERROR:
        try:
            failure = SastFailurePayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Code SAST analyzer returned an invalid result.") from None
        if failure.reason in _ERROR_REASONS:
            raise ScannerError(f"Code SAST scan failed ({failure.reason}).")
    raise ScannerError("Code SAST analyzer returned an invalid result.")


def _bounded_location(raw_path: str, display_path: str, start_line: int, end_line: int) -> str:
    suffix = str(start_line) if end_line == start_line else f"{start_line}-{end_line}"
    max_path_len = MAX_LOCATION_LENGTH - len(suffix) - 1
    if max_path_len <= 1:
        return suffix[:MAX_LOCATION_LENGTH]
    if len(display_path) <= max_path_len and raw_path == display_path:
        return f"{display_path}:{suffix}"
    # Embed a stable digest of the full pre-redaction path whenever truncation or redaction
    # could collapse two distinct files onto the same location / fingerprint.
    digest = hashlib.sha256(raw_path.encode("utf-8")).hexdigest()[:12]
    tag = f"#{digest}"
    prefix_budget = max_path_len - len(tag) - 1
    if prefix_budget <= 0:
        return f"{tag}:{suffix}"[:MAX_LOCATION_LENGTH]
    bounded_path = (
        f"{display_path[:prefix_budget]}…{tag}"
        if len(display_path) > prefix_budget
        else f"{display_path}{tag}"
    )
    return f"{bounded_path}:{suffix}"


def _bounded_sast_details(payload: SastOkPayload) -> dict[str, JsonValue]:
    sample: list[JsonValue] = [
        {"path": redact_code_text(entry.path), "reason": entry.reason}
        for entry in payload.extraction.skipped_sample
    ]
    skipped_files: dict[str, JsonValue] = {
        "vendored": payload.skipped_files.vendored,
        "minified": payload.skipped_files.minified,
        "generated": payload.skipped_files.generated,
        "large": payload.skipped_files.large,
    }
    capped_rules: list[JsonValue] = list(payload.capped_rules)
    # Any report-level scan error, size/extraction pruning limit, or repo cap means whole-scanner
    # coverage is incomplete, even if a specific rule also hit its per-rule cap.
    pruned_for_limits = payload.skipped_files.large > 0 or payload.extraction.skipped > 0
    effective_truncated = payload.findings_truncated or payload.scan_errors > 0 or pruned_for_limits
    repo_capped = effective_truncated and (
        payload.scan_errors > 0
        or pruned_for_limits
        or len(payload.findings) >= MAX_FINDINGS_PER_REPO
        or not payload.capped_rules
    )
    truncated_sample = False
    while True:
        details: dict[str, JsonValue] = {
            "engine": payload.engine,
            "engine_version": payload.engine_version,
            "format": payload.extraction.format,
            "files": payload.extraction.files,
            "total_bytes": payload.extraction.total_bytes,
            "skipped": payload.extraction.skipped,
            "skipped_sample": sample,
            "skipped_files": skipped_files,
            "findings_truncated": effective_truncated,
            "repo_capped": repo_capped,
            "capped_rules": capped_rules,
            "scan_errors": payload.scan_errors,
        }
        if truncated_sample:
            details["skipped_sample_truncated"] = True
        encoded = json.dumps({"sast_scan": details}, ensure_ascii=False, allow_nan=False).encode(
            "utf-8"
        )
        if len(encoded) <= MAX_ASSET_DETAILS_BYTES:
            return details
        if not sample:
            return {
                "engine": payload.engine,
                "engine_version": payload.engine_version,
                "format": payload.extraction.format,
                "files": payload.extraction.files,
                "total_bytes": payload.extraction.total_bytes,
                "skipped": payload.extraction.skipped,
                "skipped_sample": [],
                "skipped_sample_truncated": True,
                "skipped_files": skipped_files,
                "findings_truncated": effective_truncated,
                "repo_capped": repo_capped,
                "capped_rules": capped_rules,
                "scan_errors": payload.scan_errors,
            }
        sample.pop()
        truncated_sample = True


_CONFIDENCE_MAP = {
    "high": Confidence.HIGH,
    "medium": Confidence.MEDIUM,
    "low": Confidence.LOW,
}


def parse_sast_output(result: SandboxResult, *, target: AssetRef) -> ScanOutput:
    """Validate SAST wrapper output, re-redact evidence text, and build `ScanOutput`."""
    ok = _parse_contract(result)

    seen: set[tuple[str, str]] = set()
    findings: list[RawFinding] = []
    for item in ok.findings:
        safe_path = redact_code_text(item.path)
        location = _bounded_location(item.path, safe_path, item.start_line, item.end_line)
        dedupe_key = (item.rule, location)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)

        safe_snippet = redact_code_text(item.snippet)
        safe_message = redact_code_text(item.message)
        evidence = RawEvidence(
            kind=EvidenceKind.RAW,
            data={
                "path": safe_path,
                "start_line": item.start_line,
                "end_line": item.end_line,
                "rule": item.rule,
                "engine_rule": item.engine_rule,
                "language": item.language,
                "message": safe_message,
                "snippet": safe_snippet,
                "snippet_truncated": item.snippet_truncated,
            },
        )
        findings.append(
            RawFinding(
                rule_id=item.rule,
                location=location,
                confidence=_CONFIDENCE_MAP[item.confidence],
                evidence=(evidence,),
            )
        )

    observation = AssetObservation(
        asset=target,
        details={"sast_scan": _bounded_sast_details(ok)},
    )
    return ScanOutput(findings=tuple(findings), observations=(observation,))

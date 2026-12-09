"""Strict contract parser and normalizer for `sandbox_tools/secrets.py` output (ADR 0035, #217)."""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError, model_validator

from attacksurf.domain.findings import Confidence, EvidenceKind, Severity
from attacksurf.domain.references import MAX_STATIC_REFERENCES, StaticReference
from attacksurf.domain.rules.code import INTERNAL_HOST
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
from attacksurf.domain.secrets import SecretHasher, SecretHashError

MAX_ANALYZER_STDOUT_BYTES = 1024 * 1024
MAX_FINDINGS = 1000
MAX_SKIPPED_SAMPLE = 50
MAX_OCCURRENCES = 20
_EXIT_REJECTED = 3
_EXIT_ERROR = 4

FALLBACK_RULE = "code.secrets.other"

PREVIEW_RE = re.compile(r"^(?:\[redacted\]|…[^…]{2}|[^…]{4}…[^…]{4})$")
RULE_RE = re.compile(r"^[a-z0-9-]{1,64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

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
        "too_many_findings",
        "output_too_large",
    }
)
_ERROR_REASONS = frozenset({"io_error", "tool_failed", "invalid_report"})

_TEST_PATH_SEGMENTS = frozenset(
    {
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "fixture",
        "fixtures",
        "testdata",
        "test_data",
        "mocks",
        "__mocks__",
    }
)

GITLEAKS_RULE_MAP: dict[str, str] = {
    "aws-access-token": "code.secrets.aws_access_key",
    "aws-amazon-bedrock-api-key-long-lived": "code.secrets.aws_access_key",
    "aws-amazon-bedrock-api-key-short-lived": "code.secrets.aws_access_key",
    "github-pat": "code.secrets.github_token",
    "github-fine-grained-pat": "code.secrets.github_token",
    "github-oauth": "code.secrets.github_token",
    "github-app-token": "code.secrets.github_token",
    "github-refresh-token": "code.secrets.github_token",
    "gitlab-pat": "code.secrets.gitlab_token",
    "gitlab-pat-routable": "code.secrets.gitlab_token",
    "gitlab-deploy-token": "code.secrets.gitlab_token",
    "gitlab-runner-authentication-token": "code.secrets.gitlab_token",
    "gitlab-runner-authentication-token-routable": "code.secrets.gitlab_token",
    "gitlab-cicd-job-token": "code.secrets.gitlab_token",
    "gitlab-incoming-mail-token": "code.secrets.gitlab_token",
    "gitlab-feed-token": "code.secrets.gitlab_token",
    "gitlab-feature-flag-client-token": "code.secrets.gitlab_token",
    "gitlab-kubernetes-agent-token": "code.secrets.gitlab_token",
    "gitlab-oauth-app-secret": "code.secrets.gitlab_token",
    "gitlab-ptt": "code.secrets.gitlab_token",
    "gitlab-rrt": "code.secrets.gitlab_token",
    "gitlab-scim-token": "code.secrets.gitlab_token",
    "gitlab-session-cookie": "code.secrets.gitlab_token",
    "private-key": "code.secrets.private_key",
    "slack-webhook-url": "code.secrets.slack_webhook",
    "slack-access-token": "code.secrets.slack_token",
    "slack-bot-token": "code.secrets.slack_token",
    "slack-user-token": "code.secrets.slack_token",
    "slack-app-token": "code.secrets.slack_token",
    "slack-config-access-token": "code.secrets.slack_token",
    "slack-config-refresh-token": "code.secrets.slack_token",
    "slack-legacy-bot-token": "code.secrets.slack_token",
    "slack-legacy-token": "code.secrets.slack_token",
    "slack-legacy-workspace-token": "code.secrets.slack_token",
    "stripe-access-token": "code.secrets.stripe_key",
    "gcp-api-key": "code.secrets.google_api_key",
    "generic-api-key": "code.secrets.generic_api_key",
}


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


class WrapperFinding(_StrictModel):
    rule: str = Field(pattern=RULE_RE.pattern)
    path: str = Field(min_length=1, max_length=512)
    line: int = Field(ge=1)
    preview: str = Field(pattern=PREVIEW_RE.pattern)
    sha256: str = Field(pattern=SHA256_RE.pattern)
    commit_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    # The repository's own `.gitleaksignore` names this result.
    suppressed: bool = False
    suppression_reason: Literal["gitleaksignore"] | None = None


HISTORY_CONTRACT_VERSION = 3


class SecretsOkPayload(_StrictModel):
    version: Literal[1, 2, 3]
    status: Literal["ok"]
    extraction: ExtractionPayload
    head_commit: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    findings: tuple[WrapperFinding, ...] = Field(max_length=MAX_FINDINGS)
    references: tuple[StaticReference, ...] | None = Field(
        default=None, max_length=MAX_STATIC_REFERENCES
    )
    # Added in v2: how many results the repository's own ignore file suppressed, and an oversized
    # file was ignored rather than applied.
    suppressed: int = Field(default=0, ge=0)
    ignore_file_ignored: bool = False

    @model_validator(mode="after")
    def check_suppression(self) -> Self:
        if self.version == HISTORY_CONTRACT_VERSION:
            if self.extraction.format != "git_pack" or self.head_commit is None:
                raise ValueError("contract v3 requires a fetched pack revision")
        elif (
            self.extraction.format == "git_pack"
            or "head_commit" in self.model_fields_set
            or any("commit_sha" in item.model_fields_set for item in self.findings)
        ):
            raise ValueError("archive contracts have no git history")
        count_fields = {"suppressed", "ignore_file_ignored"}
        finding_fields = {"suppressed", "suppression_reason"}
        if self.version == 1:
            if self.model_fields_set & count_fields or any(
                item.model_fields_set & finding_fields for item in self.findings
            ):
                raise ValueError("contract v1 has no suppression fields")
        elif "suppressed" not in self.model_fields_set or any(
            finding_fields - item.model_fields_set for item in self.findings
        ):
            raise ValueError("contract v2 requires suppression fields")
        if any(item.suppressed != (item.suppression_reason is not None) for item in self.findings):
            raise ValueError("suppression flag and reason do not match")
        if self.ignore_file_ignored and self.suppressed:
            raise ValueError("an ignored file cannot suppress findings")
        if self.suppressed != sum(1 for finding in self.findings if finding.suppressed):
            raise ValueError("suppressed count does not match the findings")
        return self


class SecretsFailurePayload(_StrictModel):
    version: Literal[1, 2, 3]
    status: Literal["rejected", "error"]
    reason: str = Field(min_length=1, max_length=64)


def is_test_path(path: str) -> bool:
    """True when `path` sits under a test/fixture/mock directory or uses a test filename."""
    parts = [segment.lower() for segment in path.replace("\\", "/").split("/") if segment]
    if any(segment in _TEST_PATH_SEGMENTS for segment in parts):
        return True
    filename = parts[-1] if parts else ""
    return (
        fnmatchcase(filename, "test_*")
        or fnmatchcase(filename, "*_test.*")
        or fnmatchcase(filename, "*.test.*")
        or fnmatchcase(filename, "*.spec.*")
    )


def map_gitleaks_rule(gitleaks_rule: str) -> str:
    return GITLEAKS_RULE_MAP.get(gitleaks_rule, FALLBACK_RULE)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _parse_contract(result: SandboxResult) -> SecretsOkPayload:
    if result.timed_out:
        raise ScannerError("Code secret scan timed out.")
    if result.output_exceeded or len(result.stdout) > MAX_ANALYZER_STDOUT_BYTES:
        raise ScannerError("Code secret analyzer output exceeded the size limit.")
    try:
        parsed = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ScannerError("Code secret analyzer returned an invalid result.") from None
    if not isinstance(parsed, Mapping):
        raise ScannerError("Code secret analyzer returned an invalid result.")

    status = parsed.get("status")
    if status == "ok" and result.exit_code == 0:
        try:
            return SecretsOkPayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Code secret analyzer returned an invalid result.") from None
    if status == "rejected" and result.exit_code == _EXIT_REJECTED:
        try:
            failure = SecretsFailurePayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Code secret analyzer returned an invalid result.") from None
        if failure.reason in _REJECTED_REASONS:
            raise ScannerError(f"Archive rejected by secret scanner ({failure.reason}).")
    if status == "error" and result.exit_code == _EXIT_ERROR:
        try:
            failure = SecretsFailurePayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Code secret analyzer returned an invalid result.") from None
        if failure.reason in _ERROR_REASONS:
            raise ScannerError(f"Code secret scan failed ({failure.reason}).")
    raise ScannerError("Code secret analyzer returned an invalid result.")


@dataclass
class _FindingGroup:
    preview: str
    gitleaks_rules: set[str] = field(default_factory=set)
    # `(path, line) -> (test_path, suppressed_by_the_repository)`
    occurrences: dict[tuple[str, int, str], tuple[bool, bool]] = field(default_factory=dict)


def _bounded_extraction_details(
    extraction: ExtractionPayload, *, suppressed: int | None, ignore_file_ignored: bool
) -> dict[str, JsonValue]:
    sample: list[JsonValue] = [
        {"path": entry.path, "reason": entry.reason} for entry in extraction.skipped_sample
    ]
    truncated = False
    while True:
        details: dict[str, JsonValue] = {
            "format": extraction.format,
            "files": extraction.files,
            "total_bytes": extraction.total_bytes,
            "skipped": extraction.skipped,
            "skipped_sample": sample,
        }
        if suppressed is not None:
            details["suppressed"] = suppressed
        if ignore_file_ignored:
            details["ignore_file_ignored"] = True
        if truncated:
            details["skipped_sample_truncated"] = True
        encoded = json.dumps({"secrets_scan": details}, ensure_ascii=False, allow_nan=False).encode(
            "utf-8"
        )
        if len(encoded) <= MAX_ASSET_DETAILS_BYTES:
            return details
        if not sample:
            return {
                "format": extraction.format,
                "files": extraction.files,
                "total_bytes": extraction.total_bytes,
                "skipped": extraction.skipped,
                "skipped_sample": [],
                "skipped_sample_truncated": True,
            }
        sample.pop()
        truncated = True


def parse_secrets_output(
    result: SandboxResult,
    *,
    org_id: UUID,
    target: AssetRef,
    secret_hasher: SecretHasher,
    expected_commit: str | None = None,
) -> ScanOutput:
    """Validate wrapper output, key-hash secrets per org, group occurrences, and cap details."""
    ok = _parse_contract(result)
    if ok.head_commit != expected_commit:
        raise ScannerError("Secret analyzer did not scan the authorized revision.")

    groups: dict[tuple[str, str], _FindingGroup] = {}
    for item in ok.findings:
        try:
            keyed_hash = secret_hasher.key_hash(org_id, item.sha256)
        except SecretHashError as exc:
            raise ScannerError("Secret hashing is not configured.") from exc
        catalog_rule = map_gitleaks_rule(item.rule)
        key = (catalog_rule, keyed_hash)
        group = groups.get(key)
        if group is None:
            group = _FindingGroup(preview=item.preview)
            groups[key] = group
        group.gitleaks_rules.add(item.rule)
        occurrence = (item.path, item.line, item.commit_sha or "")
        # Several rules or redacted paths can map to the same displayed occurrence. Never let
        # a duplicate that was ignored overwrite a live match at that location.
        _, prior_suppressed = group.occurrences.get(occurrence, (False, True))
        group.occurrences[occurrence] = (
            is_test_path(item.path),
            prior_suppressed and item.suppressed,
        )

    findings: list[RawFinding] = []
    for (catalog_rule, keyed_hash), group in sorted(groups.items()):
        sorted_occ = sorted(group.occurrences.items(), key=lambda pair: pair[0])
        first_history = next((pair for pair in sorted_occ if pair[0][2]), None)
        shown = sorted_occ[:MAX_OCCURRENCES]
        if first_history is not None and not any(key[2] for key, _ in shown):
            shown[-1] = first_history
        shown_occ: list[JsonValue] = [
            {
                "path": path,
                "line": line,
                "test_path": test_flag,
                "suppressed": suppressed_flag,
                **({"commit_sha": commit} if commit else {}),
            }
            for (path, line, commit), (test_flag, suppressed_flag) in shown
        ]
        gitleaks_rule = sorted(group.gitleaks_rules)[0]
        test_only = all(test_flag for _, (test_flag, _suppressed) in sorted_occ)
        suppressed_occurrences = sum(
            1 for _, (_test_flag, suppressed_flag) in sorted_occ if suppressed_flag
        )
        # Only a fully ignored group is suppressed: one live occurrence keeps the finding real.
        source_suppressed = suppressed_occurrences == len(sorted_occ)
        evidence = RawEvidence(
            kind=EvidenceKind.RAW,
            data={
                "secret_hash": keyed_hash,
                "preview": group.preview,
                "gitleaks_rule": gitleaks_rule,
                "occurrences": shown_occ,
                "occurrences_truncated": len(sorted_occ) > MAX_OCCURRENCES,
                "test_only": test_only,
                **({"history_observed": True} if first_history is not None else {}),
                "source_suppressed": source_suppressed,
                "suppressed_occurrences": suppressed_occurrences,
            },
        )
        remediation_ctx = {"gitleaks_rule": gitleaks_rule} if catalog_rule == FALLBACK_RULE else {}
        findings.append(
            RawFinding(
                rule_id=catalog_rule,
                location=f"secret:{keyed_hash}",
                confidence=Confidence.HIGH,
                severity=Severity.HIGH
                if first_history and all(key[2] for key, _ in sorted_occ)
                else None,
                remediation_context=remediation_ctx,
                evidence=(evidence,),
                suppressed=source_suppressed,
                suppression_reason="gitleaksignore" if source_suppressed else None,
            )
        )

    if internal := _internal_host_finding(ok.references or ()):
        if len(findings) >= MAX_FINDINGS:
            raise ScannerError("Code analysis produced too many findings.")
        findings.append(internal)
    observation = AssetObservation(
        asset=target,
        details={
            "secrets_scan": {
                **_bounded_extraction_details(
                    ok.extraction,
                    suppressed=None if ok.version == 1 else ok.suppressed,
                    ignore_file_ignored=ok.ignore_file_ignored,
                ),
                **({"history_scanned": True} if ok.head_commit is not None else {}),
            }
        },
    )
    return ScanOutput(
        findings=tuple(findings), observations=(observation,), static_references=ok.references
    )


def _internal_host_finding(references: tuple[StaticReference, ...]) -> RawFinding | None:
    # Keep the finding identity stable as hosts move or change within the evidence sample.
    hosts = sorted({ref.host for ref in references if ref.in_config and ref.is_internal})
    if not hosts:
        return None
    limit = 20
    shown: list[JsonValue] = list(hosts[:limit])
    return RawFinding(
        rule_id=INTERNAL_HOST.id,
        evidence=(RawEvidence(data={"hosts": shown, "truncated": len(hosts) > limit}),),
    )

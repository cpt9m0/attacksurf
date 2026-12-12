"""Strict contract parser and normalizer for `sandbox_tools/config.py` output (#95)."""

import json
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
MAX_INVENTORY_LANGUAGES = 12
MAX_INVENTORY_MANIFESTS = 20
MAX_INVENTORY_ENTRYPOINTS = 15
MAX_INVENTORY_DEPLOY_TARGETS = 15
_EXIT_REJECTED = 3
_EXIT_ERROR = 4

ALLOWED_CONFIG_RULES = frozenset(
    {
        "code.ci.pull_request_target_checkout",
        "code.ci.script_injection",
        "code.ci.unpinned_action",
        "code.ci.excessive_permissions",
        "code.docker.root_user",
        "code.docker.add_remote_url",
        "code.docker.secret_in_env",
        "code.docker.latest_tag",
        "code.iac.public_bucket",
        "code.iac.open_ingress",
        "code.iac.privileged_pod",
    }
)
_FAMILY_PREFIX = {
    "ci": "code.ci.",
    "docker": "code.docker.",
    "iac": "code.iac.",
}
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
        "too_many_findings",
        "incomplete_coverage",
    }
)
_ERROR_REASONS = frozenset({"io_error", "tool_failed", "invalid_report"})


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
    generated: int = Field(ge=0)
    minified: int = Field(ge=0)
    large: int = Field(ge=0)


class ConfigWrapperFinding(_StrictModel):
    rule: str = Field(min_length=1, max_length=100)
    family: Literal["ci", "docker", "iac"]
    path: str = Field(min_length=1, max_length=512)
    line: int = Field(ge=1)
    detail: str = Field(min_length=1, max_length=256)
    meta: dict[str, JsonValue] = Field(default_factory=dict, max_length=16)

    @model_validator(mode="after")
    def validate_rule_and_family(self) -> Self:
        if self.rule not in ALLOWED_CONFIG_RULES:
            raise ValueError("unknown config rule")
        if not self.rule.startswith(_FAMILY_PREFIX[self.family]):
            raise ValueError("finding family does not match rule prefix")
        return self


class DockerfileEntrypointPayload(_StrictModel):
    path: str = Field(min_length=1, max_length=512)
    exposed_ports: tuple[str, ...] = Field(default=(), max_length=8)
    command: str | None = Field(default=None, min_length=1, max_length=64)


class CiDeployTargetPayload(_StrictModel):
    path: str = Field(min_length=1, max_length=512)
    job: str = Field(min_length=1, max_length=80)
    environment: str | None = Field(default=None, min_length=1, max_length=64)
    actions: tuple[str, ...] = Field(default=(), max_length=8)


class RepoInventoryPayload(_StrictModel):
    languages: tuple[str, ...] = Field(default=(), max_length=MAX_INVENTORY_LANGUAGES)
    manifests: tuple[str, ...] = Field(default=(), max_length=MAX_INVENTORY_MANIFESTS)
    entrypoints: tuple[DockerfileEntrypointPayload, ...] = Field(
        default=(), max_length=MAX_INVENTORY_ENTRYPOINTS
    )
    ci_deploy_targets: tuple[CiDeployTargetPayload, ...] = Field(
        default=(), max_length=MAX_INVENTORY_DEPLOY_TARGETS
    )


class ConfigOkPayload(_StrictModel):
    version: Literal[1, 2]
    status: Literal["ok"]
    extraction: ExtractionPayload
    findings: tuple[ConfigWrapperFinding, ...] = Field(max_length=MAX_FINDINGS_PER_REPO)
    skipped_files: SkippedFilesPayload
    findings_truncated: bool = False
    capped_rules: tuple[str, ...] = Field(default=(), max_length=len(ALLOWED_CONFIG_RULES))
    inventory: RepoInventoryPayload | None = None

    @model_validator(mode="after")
    def validate_caps(self) -> Self:
        counts = Counter(item.rule for item in self.findings)
        if any(count > MAX_FINDINGS_PER_RULE for count in counts.values()):
            raise ValueError("per-rule finding cap exceeded")
        if any(rule not in ALLOWED_CONFIG_RULES for rule in self.capped_rules):
            raise ValueError("unknown capped rule")
        return self


class ConfigFailurePayload(_StrictModel):
    version: Literal[1, 2]
    status: Literal["rejected", "error"]
    reason: str = Field(min_length=1, max_length=64)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _parse_contract(result: SandboxResult) -> ConfigOkPayload:
    if result.timed_out:
        raise ScannerError("Code config scan timed out.")
    if result.output_exceeded or len(result.stdout) > MAX_ANALYZER_STDOUT_BYTES:
        raise ScannerError("Code config analyzer output exceeded the size limit.")
    try:
        parsed = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ScannerError("Code config analyzer returned an invalid result.") from None
    if not isinstance(parsed, Mapping):
        raise ScannerError("Code config analyzer returned an invalid result.")

    status = parsed.get("status")
    if status == "ok" and result.exit_code == 0:
        try:
            return ConfigOkPayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Code config analyzer returned an invalid result.") from None
    if status == "rejected" and result.exit_code == _EXIT_REJECTED:
        try:
            failure = ConfigFailurePayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Code config analyzer returned an invalid result.") from None
        if failure.reason in _REJECTED_REASONS:
            raise ScannerError(f"Archive rejected by config scanner ({failure.reason}).")
    if status == "error" and result.exit_code == _EXIT_ERROR:
        try:
            failure = ConfigFailurePayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Code config analyzer returned an invalid result.") from None
        if failure.reason in _ERROR_REASONS:
            raise ScannerError(f"Code config scan failed ({failure.reason}).")
    raise ScannerError("Code config analyzer returned an invalid result.")


def _bounded_location(item: ConfigWrapperFinding) -> str:
    suffix = str(item.line)
    if item.rule == "code.docker.secret_in_env":
        variable = item.meta.get("variable")
        if isinstance(variable, str) and variable:
            suffix = f"{item.line}:{variable}"
    elif item.family == "iac":
        resource = item.meta.get("resource")
        if isinstance(resource, str) and resource:
            suffix = resource
    max_path_len = MAX_LOCATION_LENGTH - len(suffix) - 1
    if max_path_len <= 1:
        return suffix[:MAX_LOCATION_LENGTH]
    path = item.path if len(item.path) <= max_path_len else item.path[: max_path_len - 1] + "…"
    return f"{path}:{suffix}"


def _bounded_repo_inventory(inventory: RepoInventoryPayload) -> dict[str, JsonValue]:
    entrypoints: list[JsonValue] = [
        {
            "path": entry.path,
            "exposed_ports": list(entry.exposed_ports),
            **({"command": entry.command} if entry.command is not None else {}),
        }
        for entry in inventory.entrypoints
    ]
    deploy_targets: list[JsonValue] = [
        {
            "path": target.path,
            "job": target.job,
            "actions": list(target.actions),
            **({"environment": target.environment} if target.environment is not None else {}),
        }
        for target in inventory.ci_deploy_targets
    ]
    return {
        "manifests": list(inventory.manifests),
        "entrypoints": entrypoints,
        "ci_deploy_targets": deploy_targets,
    }


def _bounded_observation_details(payload: ConfigOkPayload) -> dict[str, JsonValue]:
    sample: list[JsonValue] = [
        {"path": entry.path, "reason": entry.reason} for entry in payload.extraction.skipped_sample
    ]
    skipped_files: dict[str, JsonValue] = {
        "vendored": payload.skipped_files.vendored,
        "generated": payload.skipped_files.generated,
        "minified": payload.skipped_files.minified,
        "large": payload.skipped_files.large,
    }
    capped_rules: list[JsonValue] = list(payload.capped_rules)
    languages: list[JsonValue] = (
        list(payload.inventory.languages) if payload.inventory is not None else []
    )
    repo_inventory: dict[str, JsonValue] | None = (
        _bounded_repo_inventory(payload.inventory) if payload.inventory is not None else None
    )
    truncated_sample = False

    def _assemble() -> dict[str, JsonValue]:
        config_scan: dict[str, JsonValue] = {
            "format": payload.extraction.format,
            "files": payload.extraction.files,
            "total_bytes": payload.extraction.total_bytes,
            "skipped": payload.extraction.skipped,
            "skipped_sample": sample,
            "skipped_files": skipped_files,
            "findings_truncated": payload.findings_truncated,
            "capped_rules": capped_rules,
        }
        if truncated_sample:
            config_scan["skipped_sample_truncated"] = True
        full: dict[str, JsonValue] = {"config_scan": config_scan}
        if payload.inventory is not None:
            full["languages"] = languages
            if repo_inventory is not None:
                full["repo_inventory"] = repo_inventory
        return full

    def _fits(candidate: dict[str, JsonValue]) -> bool:
        encoded = json.dumps(candidate, ensure_ascii=False, allow_nan=False).encode("utf-8")
        return len(encoded) <= MAX_ASSET_DETAILS_BYTES

    while True:
        details = _assemble()
        if _fits(details):
            return details
        if sample:
            sample.pop()
            truncated_sample = True
            continue
        if repo_inventory is not None:
            for key in ("ci_deploy_targets", "entrypoints", "manifests"):
                items = repo_inventory.get(key)
                if isinstance(items, list) and items:
                    items.pop()
                    break
            else:
                repo_inventory = None
            continue
        if languages:
            languages.pop()
            continue
        return details


def parse_config_output(result: SandboxResult, *, target: AssetRef) -> ScanOutput:
    """Validate `sandbox_tools/config.py` output and build normalized `ScanOutput`."""
    ok = _parse_contract(result)

    findings: list[RawFinding] = []
    seen_keys: set[tuple[str, str]] = set()
    for item in ok.findings:
        location = _bounded_location(item)
        dedupe_key = (item.rule, location)
        if dedupe_key in seen_keys:
            continue
        seen_keys.add(dedupe_key)
        evidence_data: dict[str, JsonValue] = {
            "family": item.family,
            "path": item.path,
            "line": item.line,
            "detail": item.detail,
        }
        if item.meta:
            evidence_data["meta"] = dict(item.meta)
        findings.append(
            RawFinding(
                rule_id=item.rule,
                location=location,
                confidence=Confidence.HIGH,
                remediation_context={"target": target.value},
                evidence=(RawEvidence(kind=EvidenceKind.RAW, data=evidence_data),),
            )
        )

    observation = AssetObservation(
        asset=target,
        details=_bounded_observation_details(ok),
    )
    return ScanOutput(findings=tuple(findings), observations=(observation,))

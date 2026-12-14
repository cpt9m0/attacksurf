"""Strict contract parser and normalizer for `sandbox_tools/binary_secrets.py` output (#103)."""

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError

from attacksurf.domain.findings import Confidence, EvidenceKind
from attacksurf.domain.references import MAX_STATIC_REFERENCES, StaticReference
from attacksurf.domain.rules.binary import CLEARTEXT_ENDPOINT, INTERNAL_HOST
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scanners import (
    AssetObservation,
    AssetRef,
    RawEvidence,
    RawFinding,
    ScannerError,
    ScanOutput,
)
from attacksurf.domain.secrets import SecretHasher, SecretHashError
from attacksurf.scanners.secrets_rules import (
    FALLBACK_RULE_TYPE,
    PREVIEW_RE,
    RULE_RE,
    SHA256_RE,
    map_gitleaks_rule_for,
)

MAX_ANALYZER_STDOUT_BYTES = 1024 * 1024
MAX_FINDINGS = 1000
MAX_OCCURRENCES = 20
_MAX_ENDPOINT_ITEMS = 20
_EXIT_REJECTED = 3
_EXIT_ERROR = 4

_RULE_PREFIX = "binary.secrets"
FALLBACK_RULE = f"{_RULE_PREFIX}.{FALLBACK_RULE_TYPE}"

_REJECTED_REASONS = frozenset(
    {
        "unsupported_format",
        "corrupt_binary",
        "input_too_large",
        "ratio_cap",
        "unsupported_method",
        "too_many_findings",
        "output_too_large",
    }
)
_ERROR_REASONS = frozenset({"io_error", "tool_failed", "invalid_report"})


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class BinaryExtractionPayload(_StrictModel):
    sources_scanned: int = Field(ge=0)
    strings_bytes: int = Field(ge=0)
    truncated: bool


class BinaryWrapperFinding(_StrictModel):
    rule: str = Field(pattern=RULE_RE.pattern)
    source: str = Field(min_length=1, max_length=256)
    encoding: Literal["ascii", "utf-16le", "utf-8"]
    preview: str = Field(pattern=PREVIEW_RE.pattern)
    sha256: str = Field(pattern=SHA256_RE.pattern)


class BinarySecretsOkPayload(_StrictModel):
    version: Literal[1]
    status: Literal["ok"]
    format: Literal["elf", "pe", "macho", "macho_fat", "apk", "ipa"]
    extraction: BinaryExtractionPayload
    findings: tuple[BinaryWrapperFinding, ...] = Field(max_length=MAX_FINDINGS)
    references: tuple[StaticReference, ...] = Field(default=(), max_length=MAX_STATIC_REFERENCES)


class BinarySecretsFailurePayload(_StrictModel):
    version: Literal[1]
    status: Literal["rejected", "error"]
    reason: str = Field(min_length=1, max_length=64)


def map_binary_gitleaks_rule(gitleaks_rule: str) -> str:
    return map_gitleaks_rule_for(_RULE_PREFIX, gitleaks_rule)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _parse_contract(result: SandboxResult) -> BinarySecretsOkPayload:
    if result.timed_out:
        raise ScannerError("Binary secret scan timed out.")
    if result.output_exceeded or len(result.stdout) > MAX_ANALYZER_STDOUT_BYTES:
        raise ScannerError("Binary secret analyzer output exceeded the size limit.")
    try:
        parsed = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ScannerError("Binary secret analyzer returned an invalid result.") from None
    if not isinstance(parsed, Mapping):
        raise ScannerError("Binary secret analyzer returned an invalid result.")

    status = parsed.get("status")
    if status == "ok" and result.exit_code == 0:
        try:
            return BinarySecretsOkPayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Binary secret analyzer returned an invalid result.") from None
    if status == "rejected" and result.exit_code == _EXIT_REJECTED:
        try:
            failure = BinarySecretsFailurePayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Binary secret analyzer returned an invalid result.") from None
        if failure.reason in _REJECTED_REASONS:
            raise ScannerError(f"Binary rejected by secret scanner ({failure.reason}).")
    if status == "error" and result.exit_code == _EXIT_ERROR:
        try:
            failure = BinarySecretsFailurePayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Binary secret analyzer returned an invalid result.") from None
        if failure.reason in _ERROR_REASONS:
            raise ScannerError(f"Binary secret scan failed ({failure.reason}).")
    raise ScannerError("Binary secret analyzer returned an invalid result.")


@dataclass
class _FindingGroup:
    preview: str
    gitleaks_rules: set[str] = field(default_factory=set)
    occurrences: set[tuple[str, str]] = field(default_factory=set)


def _is_loopback(ref: StaticReference) -> bool:
    if ref.host == "localhost" or ref.host.endswith(".localhost"):
        return True
    address = ref.address
    if address is None:
        return False
    if getattr(address, "ipv4_mapped", None) is not None:
        address = address.ipv4_mapped  # type: ignore[assignment]
    return bool(address is not None and address.is_loopback)


def _internal_host_finding(
    references: tuple[StaticReference, ...], *, target_value: str
) -> RawFinding | None:
    hosts = sorted({ref.host for ref in references if ref.is_internal})
    if not hosts:
        return None
    shown: list[JsonValue] = list(hosts[:_MAX_ENDPOINT_ITEMS])
    return RawFinding(
        rule_id=INTERNAL_HOST.id,
        remediation_context={"target": target_value},
        evidence=(
            RawEvidence(data={"hosts": shown, "truncated": len(hosts) > _MAX_ENDPOINT_ITEMS}),
        ),
    )


def _cleartext_endpoint_finding(
    references: tuple[StaticReference, ...], *, target_value: str
) -> RawFinding | None:
    endpoints = sorted(
        {ref.value for ref in references if ref.scheme == "http" and not _is_loopback(ref)}
    )
    if not endpoints:
        return None
    shown: list[JsonValue] = list(endpoints[:_MAX_ENDPOINT_ITEMS])
    return RawFinding(
        rule_id=CLEARTEXT_ENDPOINT.id,
        remediation_context={"target": target_value},
        evidence=(
            RawEvidence(
                data={"endpoints": shown, "truncated": len(endpoints) > _MAX_ENDPOINT_ITEMS}
            ),
        ),
    )


def parse_binary_secrets_output(
    result: SandboxResult,
    *,
    org_id: UUID,
    target: AssetRef,
    secret_hasher: SecretHasher,
) -> ScanOutput:
    """Validate wrapper output, key-hash secrets per org, group occurrences, and emit endpoints."""
    ok = _parse_contract(result)

    groups: dict[tuple[str, str], _FindingGroup] = {}
    for item in ok.findings:
        try:
            keyed_hash = secret_hasher.key_hash(org_id, item.sha256)
        except SecretHashError as exc:
            raise ScannerError("Secret hashing is not configured.") from exc
        catalog_rule = map_binary_gitleaks_rule(item.rule)
        key = (catalog_rule, keyed_hash)
        group = groups.get(key)
        if group is None:
            group = _FindingGroup(preview=item.preview)
            groups[key] = group
        group.gitleaks_rules.add(item.rule)
        group.occurrences.add((item.source, item.encoding))

    findings: list[RawFinding] = []
    for (catalog_rule, keyed_hash), group in sorted(groups.items()):
        sorted_occ = sorted(group.occurrences)
        shown = sorted_occ[:MAX_OCCURRENCES]
        shown_occ: list[JsonValue] = [
            {"source": source, "encoding": encoding} for source, encoding in shown
        ]
        gitleaks_rule = sorted(group.gitleaks_rules)[0]
        evidence = RawEvidence(
            kind=EvidenceKind.RAW,
            data={
                "secret_hash": keyed_hash,
                "preview": group.preview,
                "gitleaks_rule": gitleaks_rule,
                "occurrences": shown_occ,
                "occurrences_truncated": len(sorted_occ) > MAX_OCCURRENCES,
            },
        )
        remediation_ctx = {"target": target.value}
        if catalog_rule == FALLBACK_RULE:
            remediation_ctx["gitleaks_rule"] = gitleaks_rule
        findings.append(
            RawFinding(
                rule_id=catalog_rule,
                location=f"secret:{keyed_hash}",
                confidence=Confidence.HIGH,
                remediation_context=remediation_ctx,
                evidence=(evidence,),
            )
        )

    for extra in (
        _internal_host_finding(ok.references, target_value=target.value),
        _cleartext_endpoint_finding(ok.references, target_value=target.value),
    ):
        if extra is not None:
            if len(findings) >= MAX_FINDINGS:
                raise ScannerError("Binary analysis produced too many findings.")
            findings.append(extra)

    observation = AssetObservation(
        asset=target,
        details={
            "secrets_scan": {
                "format": ok.format,
                "sources_scanned": ok.extraction.sources_scanned,
                "strings_bytes": ok.extraction.strings_bytes,
                "truncated": ok.extraction.truncated,
            }
        },
    )
    return ScanOutput(
        findings=tuple(findings), observations=(observation,), static_references=ok.references
    )

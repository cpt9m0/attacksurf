"""Binary and mobile app risk summary contract and input types (#110, ADR 0036, ADR 0037).

Builds a bounded, redacted `BinarySummaryInput` from scanner facts, previous-version diff, and
prioritized findings (no raw binary bytes, no disassembly, no certificate identities, no database
IDs in the prompt), calls the LLM with `binary_summary/v1`, and maps `F1`..`F25` references back
to real finding UUIDs.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any
from uuid import UUID

from attacksurf.ai.prompts import load_prompt
from attacksurf.ai.redaction import redact_text
from attacksurf.ai.schemas import (
    FINDING_REF_PATTERN,
    BinaryCapabilities,
    BinarySummary,
    FalsePositiveLikelihood,
    StoredBinarySummary,
    StoredKeyRisk,
    TriagePriority,
)
from attacksurf.ai.summary import (
    SUMMARY_MAX_TOKENS,
    SummaryDiff,
    diff_payload,
)
from attacksurf.ai.untrusted import cap, scan_data_block
from attacksurf.domain.findings import Severity
from attacksurf.domain.llm import LLMConfig, LLMProvider, LLMResult, Message

BINARY_SUMMARY_PROMPT_VERSION = "binary_summary/v1"
BINARY_SUMMARY_MAX_TOKENS = SUMMARY_MAX_TOKENS
MAX_BINARY_SUMMARY_FINDINGS = 25
MAX_BINARY_SUMMARY_LIBRARIES = 30
MAX_BINARY_SUMMARY_COMPONENTS = 30
MAX_BINARY_SUMMARY_FRAMEWORKS = 30
MAX_BINARY_SUMMARY_PERMISSIONS = 40
MAX_BINARY_SUMMARY_IPC_SIGNALS = 20
MAX_BINARY_SUMMARY_ENDPOINTS = 30
MAX_BINARY_SUMMARY_PRIVACY_SDKS = 30
MAX_BINARY_SUMMARY_DIFF_ITEMS = 30
MAX_BINARY_SUMMARY_DIFF_RULES = 15
MAX_BINARY_SUMMARY_LOCATION_LENGTH = 200
MAX_BINARY_SUMMARY_RATIONALE_LENGTH = 300
BINARY_SUMMARY_STRING_LENGTH = 500

_FINDING_REF = re.compile(FINDING_REF_PATTERN)
_SECRET_LOCATION_RE = re.compile(r"^secret:[0-9a-f]{32,}$")
_BINARY_OMITTED_MARKER = "[binary data omitted]"
_BINARY_DROPPED_KEYS = frozenset(
    {
        "secret_hash",
        "sha256",
        "vuln_set_sha256",
        "subject",
        "issuer",
        "bytes",
        "raw_bytes",
        "binary_bytes",
        "content_b64",
        "base64",
        "disassembly",
        "decompiled",
        "strings_dump",
        "raw_strings",
    }
)


@dataclass(frozen=True)
class BinaryComponentFact:
    """One native component or mobile library fact observed inside the binary."""

    name: str
    version: str | None = None
    source: str = ""
    vulnerable: bool = False


@dataclass(frozen=True)
class BinaryPrivacySdkFact:
    """One privacy-relevant tracker, analytics, ads, attribution, or crash SDK."""

    name: str
    package: str | None = None
    category: str = ""
    versions: tuple[str, ...] = ()
    vulnerable: bool = False


@dataclass(frozen=True)
class BinaryCapabilityFacts:
    """Scanner-observed capability facts across network, crypto, IPC, and permissions."""

    network_libraries: tuple[str, ...] = ()
    crypto_libraries: tuple[str, ...] = ()
    ipc_signals: tuple[str, ...] = ()
    dangerous_permissions: tuple[str, ...] = ()
    other_permissions: tuple[str, ...] = ()
    total_permissions_count: int = 0
    linked_assets: tuple[str, ...] = ()
    external_references: tuple[str, ...] = ()
    mobile_posture: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))


@dataclass(frozen=True)
class BinaryFacts:
    """Normalized scanner facts for one native executable or mobile app (never raw bytes)."""

    format: str
    platform: str
    display_name: str
    filename: str = ""
    package_id: str | None = None
    version: str | None = None
    arch_summary: str = ""
    size_bytes: int | None = None
    short_sha256: str = ""
    file_types: tuple[str, ...] = ()
    app_hints: tuple[str, ...] = ()
    build_hints: tuple[str, ...] = ()
    signing_summary: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    hardening_summary: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    build_metadata: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    frameworks: tuple[str, ...] = ()
    components: tuple[BinaryComponentFact, ...] = ()
    privacy_sdks: tuple[BinaryPrivacySdkFact, ...] = ()
    tracker_categories: tuple[str, ...] = ()
    capabilities: BinaryCapabilityFacts = field(default_factory=BinaryCapabilityFacts)


@dataclass(frozen=True)
class BinaryVersionDiff:
    """Deterministic diff between this binary build and the previous version of the same app."""

    previous_version: str | None
    previous_short_sha256: str
    added_permissions: tuple[str, ...] = ()
    removed_permissions: tuple[str, ...] = ()
    added_dangerous_permissions: tuple[str, ...] = ()
    removed_dangerous_permissions: tuple[str, ...] = ()
    added_endpoints: tuple[str, ...] = ()
    removed_endpoints: tuple[str, ...] = ()
    added_components: tuple[str, ...] = ()
    removed_components: tuple[str, ...] = ()
    updated_components: tuple[str, ...] = ()
    added_exported_components: tuple[str, ...] = ()
    removed_exported_components: tuple[str, ...] = ()
    added_privacy_sdks: tuple[str, ...] = ()
    removed_privacy_sdks: tuple[str, ...] = ()
    previous_open_findings: int = 0
    current_open_findings: int = 0
    new_finding_rules: tuple[str, ...] = ()
    resolved_finding_rules: tuple[str, ...] = ()


@dataclass(frozen=True)
class BinarySummaryFindingTriage:
    """Current (non-stale) AI triage context carried into the binary summary prompt."""

    priority: TriagePriority
    adjusted_severity: Severity
    false_positive_likelihood: FalsePositiveLikelihood
    rationale: str


@dataclass(frozen=True)
class BinarySummaryFinding:
    """One binary finding observed by the scan, with no raw bytes or secret hashes."""

    ref: str
    finding_id: UUID
    rule_id: str
    category: str
    title: str
    severity: Severity
    location: str
    triage: BinarySummaryFindingTriage | None = None


@dataclass(frozen=True)
class BinarySummaryInput:
    """Everything one binary/app risk summary call may see."""

    facts: BinaryFacts
    version_diff: BinaryVersionDiff | None
    rescan_changes: SummaryDiff | None
    findings: tuple[BinarySummaryFinding, ...]

    def __post_init__(self) -> None:
        if len(self.findings) > MAX_BINARY_SUMMARY_FINDINGS:
            raise ValueError(
                f"a binary summary input holds at most {MAX_BINARY_SUMMARY_FINDINGS} findings"
            )
        finding_refs = [finding.ref for finding in self.findings]
        if not all(_FINDING_REF.fullmatch(ref) for ref in finding_refs):
            raise ValueError("finding refs must be F1 to F99")
        if len(set(finding_refs)) != len(finding_refs):
            raise ValueError("finding refs must be unique within a binary summary input")


@dataclass(frozen=True)
class PreparedBinarySummary:
    """Prepared prompt messages and the count of redactions performed while sanitizing."""

    messages: list[Message]
    redactions: int


@dataclass(frozen=True)
class ValidatedBinarySummary:
    """A `BinarySummary` with refs mapped to real finding IDs and invalid refs dropped."""

    headline: str
    overview: str
    capabilities: BinaryCapabilities
    privacy_sdks: str
    top_risks: tuple[StoredKeyRisk, ...]
    changes: str
    next_actions: tuple[str, ...]

    def to_stored(
        self,
        *,
        prompt_version: str,
        config: LLMConfig,
        generated_at: datetime,
    ) -> StoredBinarySummary:
        """Build the `StoredBinarySummary` record to persist on `Scan.ai_summary`."""
        return StoredBinarySummary(
            headline=self.headline,
            overview=self.overview,
            capabilities=self.capabilities,
            privacy_sdks=self.privacy_sdks,
            top_risks=list(self.top_risks),
            changes=self.changes,
            next_actions=list(self.next_actions),
            prompt_version=prompt_version,
            provider=config.provider,
            model=config.model,
            generated_at=generated_at,
        )


class _SummarySanitizer:
    """Drops raw binary/cert-identity fields, rejects NUL bytes, and redacts untrusted strings."""

    def __init__(self) -> None:
        self.redactions = 0

    def text(self, value: str, limit: int) -> str:
        if "\x00" in value:
            return _BINARY_OMITTED_MARKER
        result = redact_text(value)
        self.redactions += result.count
        return cap(result.text, limit)

    def mapping(self, data: Mapping[str, Any], *, value_limit: int = 128) -> dict[str, Any]:
        return _sanitize_value(data, self, value_limit=value_limit)


def _sanitize_value(value: Any, sanitizer: _SummarySanitizer, *, value_limit: int) -> Any:
    if isinstance(value, bytes | bytearray | memoryview):
        return _BINARY_OMITTED_MARKER
    if isinstance(value, Mapping):
        out: dict[Any, Any] = {}
        for raw_key, raw_val in value.items():
            if isinstance(raw_key, str) and raw_key.strip().lower() in _BINARY_DROPPED_KEYS:
                continue
            if isinstance(raw_val, bytes | bytearray | memoryview):
                continue
            key = sanitizer.text(raw_key, 128) if isinstance(raw_key, str) else raw_key
            out[key] = _sanitize_value(raw_val, sanitizer, value_limit=value_limit)
        return out
    if isinstance(value, list | tuple):
        return [_sanitize_value(item, sanitizer, value_limit=value_limit) for item in value]
    if isinstance(value, str):
        return sanitizer.text(value, value_limit)
    return value


def prepare_binary_summary(summary_input: BinarySummaryInput) -> PreparedBinarySummary:
    """Build redacted `binary_summary/v1` prompt messages (no DB IDs, no raw binary data)."""
    sanitizer = _SummarySanitizer()
    payload: dict[str, Any] = {
        "facts": _facts_payload(summary_input.facts, sanitizer),
        "version_diff": (
            None
            if summary_input.version_diff is None
            else _version_diff_payload(summary_input.version_diff, sanitizer)
        ),
        "rescan_changes": (
            None
            if summary_input.rescan_changes is None
            else diff_payload(summary_input.rescan_changes)
        ),
        "findings": [_finding_payload(finding, sanitizer) for finding in summary_input.findings],
    }
    block = scan_data_block(
        payload,
        max_string_length=BINARY_SUMMARY_STRING_LENGTH,
        max_items=max(MAX_BINARY_SUMMARY_PERMISSIONS, 50),
    )
    messages = load_prompt(BINARY_SUMMARY_PROMPT_VERSION).messages(scan_data=block)
    return PreparedBinarySummary(messages=messages, redactions=sanitizer.redactions)


def build_binary_summary_messages(summary_input: BinarySummaryInput) -> list[Message]:
    """The released binary summary prompt with redacted scanner facts (no DB IDs, no bytes)."""
    return prepare_binary_summary(summary_input).messages


def send_prepared_binary_summary(
    provider: LLMProvider, prepared: PreparedBinarySummary
) -> LLMResult[BinarySummary]:
    """Send already prepared binary summary messages to `provider`."""
    return provider.complete(
        prepared.messages,
        schema=BinarySummary,
        max_tokens=BINARY_SUMMARY_MAX_TOKENS,
    )


def summarize_binary(
    provider: LLMProvider, summary_input: BinarySummaryInput
) -> LLMResult[BinarySummary]:
    """One binary/app risk summary call for `summary_input`."""
    return send_prepared_binary_summary(provider, prepare_binary_summary(summary_input))


def validate_binary_summary(
    summary_input: BinarySummaryInput, reply: BinarySummary
) -> ValidatedBinarySummary:
    """Map `top_risks` finding refs to real finding UUIDs, dropping unknown and duplicate refs."""
    by_ref = {finding.ref: finding for finding in summary_input.findings}

    top_risks: list[StoredKeyRisk] = []
    seen_risks: set[str] = set()
    for risk in reply.top_risks:
        finding = by_ref.get(risk.finding_ref)
        if finding is None or risk.finding_ref in seen_risks:
            continue
        seen_risks.add(risk.finding_ref)
        top_risks.append(StoredKeyRisk(finding_id=finding.finding_id, why=risk.why))

    return ValidatedBinarySummary(
        headline=reply.headline,
        overview=reply.overview,
        capabilities=reply.capabilities,
        privacy_sdks=reply.privacy_sdks,
        top_risks=tuple(top_risks),
        changes=reply.changes,
        next_actions=tuple(reply.next_actions),
    )


def _str_list(items: tuple[str, ...], sanitizer: _SummarySanitizer, limit: int, max_len: int = 200):
    return [sanitizer.text(item, max_len) for item in items[:limit]]


def _facts_payload(facts: BinaryFacts, sanitizer: _SummarySanitizer) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "format": sanitizer.text(facts.format, 32),
        "platform": sanitizer.text(facts.platform, 32),
        "display_name": sanitizer.text(facts.display_name, 200),
    }
    optional_strings = (
        ("filename", facts.filename, 200),
        ("package_id", facts.package_id, 200),
        ("version", facts.version, 64),
        ("arch_summary", facts.arch_summary, 200),
        ("short_sha256", facts.short_sha256, 16),
    )
    for key, value, max_len in optional_strings:
        if value:
            payload[key] = sanitizer.text(value, max_len)
    if facts.size_bytes is not None:
        payload["size_bytes"] = facts.size_bytes
    optional_lists = (
        ("file_types", facts.file_types, 16, 64),
        ("app_hints", facts.app_hints, 16, 64),
        ("build_hints", facts.build_hints, 16, 64),
        ("frameworks", facts.frameworks, MAX_BINARY_SUMMARY_FRAMEWORKS, 160),
        ("tracker_categories", facts.tracker_categories, 16, 64),
    )
    for key, items, count_limit, max_len in optional_lists:
        if items:
            payload[key] = _str_list(items, sanitizer, count_limit, max_len)
    for key, mapping in (
        ("signing_summary", facts.signing_summary),
        ("hardening_summary", facts.hardening_summary),
        ("build_metadata", facts.build_metadata),
    ):
        if mapping and (sanitized := sanitizer.mapping(mapping)):
            payload[key] = sanitized
    if facts.components:
        payload["components"] = _components_payload(facts.components, sanitizer)
    if facts.privacy_sdks:
        payload["privacy_sdks"] = _privacy_sdks_payload(facts.privacy_sdks, sanitizer)
    payload["capabilities"] = _capabilities_payload(facts.capabilities, sanitizer)
    return payload


def _components_payload(
    components: tuple[BinaryComponentFact, ...], sanitizer: _SummarySanitizer
) -> list[dict[str, Any]]:
    return [
        {
            "name": sanitizer.text(comp.name, 160),
            **({"version": sanitizer.text(comp.version, 64)} if comp.version else {}),
            **({"source": sanitizer.text(comp.source, 32)} if comp.source else {}),
            "vulnerable": comp.vulnerable,
        }
        for comp in components[:MAX_BINARY_SUMMARY_COMPONENTS]
    ]


def _privacy_sdks_payload(
    sdks: tuple[BinaryPrivacySdkFact, ...], sanitizer: _SummarySanitizer
) -> list[dict[str, Any]]:
    return [
        {
            "name": sanitizer.text(sdk.name, 160),
            **({"package": sanitizer.text(sdk.package, 160)} if sdk.package else {}),
            **({"category": sanitizer.text(sdk.category, 64)} if sdk.category else {}),
            **({"versions": _str_list(sdk.versions, sanitizer, 5, 64)} if sdk.versions else {}),
            "vulnerable": sdk.vulnerable,
        }
        for sdk in sdks[:MAX_BINARY_SUMMARY_PRIVACY_SDKS]
    ]


def _capabilities_payload(
    caps: BinaryCapabilityFacts, sanitizer: _SummarySanitizer
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "network_libraries": _str_list(
            caps.network_libraries, sanitizer, MAX_BINARY_SUMMARY_LIBRARIES, 128
        ),
        "crypto_libraries": _str_list(
            caps.crypto_libraries, sanitizer, MAX_BINARY_SUMMARY_LIBRARIES, 128
        ),
        "ipc_signals": _str_list(caps.ipc_signals, sanitizer, MAX_BINARY_SUMMARY_IPC_SIGNALS, 200),
        "dangerous_permissions": _str_list(
            caps.dangerous_permissions, sanitizer, MAX_BINARY_SUMMARY_PERMISSIONS, 160
        ),
        "other_permissions": _str_list(
            caps.other_permissions, sanitizer, MAX_BINARY_SUMMARY_PERMISSIONS, 160
        ),
        "total_permissions_count": caps.total_permissions_count,
        "linked_assets": _str_list(
            caps.linked_assets, sanitizer, MAX_BINARY_SUMMARY_ENDPOINTS, 200
        ),
        "external_references": _str_list(
            caps.external_references, sanitizer, MAX_BINARY_SUMMARY_ENDPOINTS, 200
        ),
    }
    if caps.mobile_posture:
        sanitized = sanitizer.mapping(caps.mobile_posture)
        if sanitized:
            out["mobile_posture"] = sanitized
    return out


def _version_diff_payload(diff: BinaryVersionDiff, sanitizer: _SummarySanitizer) -> dict[str, Any]:
    return {
        "previous_version": (
            sanitizer.text(diff.previous_version, 64) if diff.previous_version else None
        ),
        "previous_short_sha256": sanitizer.text(diff.previous_short_sha256, 16),
        "added_permissions": _str_list(
            diff.added_permissions, sanitizer, MAX_BINARY_SUMMARY_DIFF_ITEMS, 160
        ),
        "removed_permissions": _str_list(
            diff.removed_permissions, sanitizer, MAX_BINARY_SUMMARY_DIFF_ITEMS, 160
        ),
        "added_dangerous_permissions": _str_list(
            diff.added_dangerous_permissions, sanitizer, MAX_BINARY_SUMMARY_DIFF_ITEMS, 160
        ),
        "removed_dangerous_permissions": _str_list(
            diff.removed_dangerous_permissions, sanitizer, MAX_BINARY_SUMMARY_DIFF_ITEMS, 160
        ),
        "added_endpoints": _str_list(
            diff.added_endpoints, sanitizer, MAX_BINARY_SUMMARY_DIFF_ITEMS, 200
        ),
        "removed_endpoints": _str_list(
            diff.removed_endpoints, sanitizer, MAX_BINARY_SUMMARY_DIFF_ITEMS, 200
        ),
        "added_components": _str_list(
            diff.added_components, sanitizer, MAX_BINARY_SUMMARY_DIFF_ITEMS, 160
        ),
        "removed_components": _str_list(
            diff.removed_components, sanitizer, MAX_BINARY_SUMMARY_DIFF_ITEMS, 160
        ),
        "updated_components": _str_list(
            diff.updated_components, sanitizer, MAX_BINARY_SUMMARY_DIFF_ITEMS, 200
        ),
        "added_exported_components": _str_list(
            diff.added_exported_components, sanitizer, MAX_BINARY_SUMMARY_DIFF_ITEMS, 200
        ),
        "removed_exported_components": _str_list(
            diff.removed_exported_components, sanitizer, MAX_BINARY_SUMMARY_DIFF_ITEMS, 200
        ),
        "added_privacy_sdks": _str_list(
            diff.added_privacy_sdks, sanitizer, MAX_BINARY_SUMMARY_DIFF_ITEMS, 160
        ),
        "removed_privacy_sdks": _str_list(
            diff.removed_privacy_sdks, sanitizer, MAX_BINARY_SUMMARY_DIFF_ITEMS, 160
        ),
        "previous_open_findings": diff.previous_open_findings,
        "current_open_findings": diff.current_open_findings,
        "new_finding_rules": _str_list(
            diff.new_finding_rules, sanitizer, MAX_BINARY_SUMMARY_DIFF_RULES, 160
        ),
        "resolved_finding_rules": _str_list(
            diff.resolved_finding_rules, sanitizer, MAX_BINARY_SUMMARY_DIFF_RULES, 160
        ),
    }


def _finding_payload(finding: BinarySummaryFinding, sanitizer: _SummarySanitizer) -> dict[str, Any]:
    location = (
        "secret:<redacted>"
        if _SECRET_LOCATION_RE.fullmatch(finding.location)
        else sanitizer.text(finding.location, MAX_BINARY_SUMMARY_LOCATION_LENGTH)
    )
    item: dict[str, Any] = {
        "ref": finding.ref,
        "rule_id": sanitizer.text(finding.rule_id, 128),
        "category": sanitizer.text(finding.category, 32),
        "title": sanitizer.text(finding.title, 300),
        "scanner_severity": finding.severity,
        "location": location,
    }
    if finding.triage is not None:
        item["triage"] = {
            "priority": finding.triage.priority,
            "adjusted_severity": finding.triage.adjusted_severity,
            "false_positive_likelihood": finding.triage.false_positive_likelihood,
            "rationale": sanitizer.text(
                finding.triage.rationale, MAX_BINARY_SUMMARY_RATIONALE_LENGTH
            ),
        }
    return item

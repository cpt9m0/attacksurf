"""Cross-module risk chains and org-level exposure summary contract (#111).

Builds a bounded, redacted, UUID-free `OrgRiskChainsInput` payload from deterministically grouped
asset-graph candidates, calls the LLM with `risk_chains/v1`, and validates every returned ref
against the exact candidate group it came from (dropping unknown and cross-component refs).
"""

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from attacksurf.ai.prompts import load_prompt
from attacksurf.ai.redaction import redact_text
from attacksurf.ai.schemas import (
    ASSET_REF_PATTERN,
    FINDING_REF_PATTERN,
    MIN_CHAIN_ASSETS,
    MIN_CHAIN_FINDINGS,
    CrossModuleRiskChain,
    FalsePositiveLikelihood,
    OrgExposureSummary,
    StoredCrossModuleRiskChain,
    StoredOrgExposureSummary,
    TriagePriority,
)
from attacksurf.ai.summary import SUMMARY_MAX_TOKENS
from attacksurf.ai.untrusted import cap, scan_data_block
from attacksurf.domain.assets import AssetType, RelationKind
from attacksurf.domain.findings import Severity
from attacksurf.domain.llm import LLMConfig, LLMProvider, LLMResult, Message
from attacksurf.domain.risk_chains import (
    MAX_CHAIN_CANDIDATES,
    MAX_ORG_CHAIN_ASSETS,
    MAX_ORG_CHAIN_FINDINGS,
    RiskChainModule,
    ordered_modules,
)

ORG_RISK_CHAINS_PURPOSE = "risk_chains"
ORG_RISK_CHAINS_PROMPT_VERSION = "risk_chains/v1"
ORG_RISK_CHAINS_MAX_TOKENS = SUMMARY_MAX_TOKENS
ORG_RISK_CHAINS_STRING_LENGTH = 500
MAX_CHAIN_LOCATION_LENGTH = 200
MAX_CHAIN_RATIONALE_LENGTH = 300
MAX_CHAIN_TECHNOLOGIES = 10

_FINDING_REF = re.compile(FINDING_REF_PATTERN)
_ASSET_REF = re.compile(ASSET_REF_PATTERN)
_SECRET_LOCATION_RE = re.compile(r"^secret:[0-9a-f]{32,}$")


@dataclass(frozen=True)
class ChainFindingTriage:
    """Current (non-stale) AI triage context attached to one candidate finding."""

    priority: TriagePriority
    adjusted_severity: Severity
    false_positive_likelihood: FalsePositiveLikelihood
    rationale: str
    likely_test_or_example: bool | None = None
    dev_dependency_only: bool | None = None


@dataclass(frozen=True)
class ChainAssetInput:
    """One active asset inside a candidate group (database ID never enters the prompt)."""

    ref: str
    asset_id: UUID
    asset_type: AssetType
    name: str
    technologies: tuple[str, ...] = ()


@dataclass(frozen=True)
class ChainEdgeInput:
    """One directed relation edge using batch-local asset refs."""

    from_ref: str
    to_ref: str
    kind: RelationKind


@dataclass(frozen=True)
class ChainFindingInput:
    """One active, non-suppressed finding inside a candidate group (no evidence/IDs in prompt)."""

    ref: str
    finding_id: UUID
    asset_ref: str
    asset_id: UUID
    module: RiskChainModule
    rule_id: str
    title: str
    severity: Severity
    location: str = ""
    triage: ChainFindingTriage | None = None


@dataclass(frozen=True)
class ChainCandidateInput:
    """One deterministically grouped connected component sent to the LLM."""

    candidate_id: str
    modules: tuple[RiskChainModule, ...]
    assets: tuple[ChainAssetInput, ...]
    edges: tuple[ChainEdgeInput, ...]
    findings: tuple[ChainFindingInput, ...]


@dataclass(frozen=True)
class OrgRiskChainsInput:
    """Everything one cross-module risk-chain call may see."""

    candidates: tuple[ChainCandidateInput, ...]

    def __post_init__(self) -> None:
        if len(self.candidates) > MAX_CHAIN_CANDIDATES:
            raise ValueError(f"risk chains input holds at most {MAX_CHAIN_CANDIDATES} candidates")
        asset_refs: list[str] = []
        finding_refs: list[str] = []
        for candidate in self.candidates:
            asset_refs.extend(asset.ref for asset in candidate.assets)
            finding_refs.extend(finding.ref for finding in candidate.findings)
        if len(asset_refs) > MAX_ORG_CHAIN_ASSETS:
            raise ValueError(f"risk chains input holds at most {MAX_ORG_CHAIN_ASSETS} assets")
        if len(finding_refs) > MAX_ORG_CHAIN_FINDINGS:
            raise ValueError(f"risk chains input holds at most {MAX_ORG_CHAIN_FINDINGS} findings")
        if not all(_ASSET_REF.fullmatch(ref) for ref in asset_refs):
            raise ValueError("asset refs must be A1 to A999")
        if len(set(asset_refs)) != len(asset_refs):
            raise ValueError("asset refs must be unique across candidates")
        if not all(_FINDING_REF.fullmatch(ref) for ref in finding_refs):
            raise ValueError("finding refs must be F1 to F99")
        if len(set(finding_refs)) != len(finding_refs):
            raise ValueError("finding refs must be unique across candidates")


@dataclass(frozen=True)
class PreparedOrgRiskChains:
    """Rendered prompt messages, deterministic cache digest, and redaction count."""

    messages: list[Message]
    graph_digest: str
    redactions: int


@dataclass(frozen=True)
class ValidatedOrgExposureSummary:
    """An `OrgExposureSummary` with refs validated against their candidate graph group."""

    headline: str
    summary: str
    risk_chains: tuple[StoredCrossModuleRiskChain, ...]
    next_actions: tuple[str, ...]
    graph_digest: str

    def to_stored(
        self,
        *,
        prompt_version: str,
        config: LLMConfig,
        generated_at: datetime,
    ) -> StoredOrgExposureSummary:
        """Build the `StoredOrgExposureSummary` persisted on `org_exposure_summaries`."""
        return StoredOrgExposureSummary(
            headline=self.headline,
            summary=self.summary,
            risk_chains=list(self.risk_chains),
            next_actions=list(self.next_actions),
            graph_digest=self.graph_digest,
            prompt_version=prompt_version,
            provider=config.provider,
            model=config.model,
            generated_at=generated_at,
        )


class _Redactor:
    def __init__(self) -> None:
        self.count = 0

    def clean(self, text: str, *, max_len: int | None = None) -> str:
        if "\x00" in text:
            return ""
        redacted = redact_text(text)
        self.count += redacted.count
        value = redacted.text
        if max_len is not None:
            return cap(value, max_len)
        return value

    def clean_location(self, location: str) -> str:
        stripped = location.strip()
        if not stripped:
            return ""
        if "\x00" in stripped:
            return ""
        if _SECRET_LOCATION_RE.fullmatch(stripped):
            return "secret:<redacted>"
        return self.clean(stripped, max_len=MAX_CHAIN_LOCATION_LENGTH)


def prepare_org_risk_chains(chain_input: OrgRiskChainsInput) -> PreparedOrgRiskChains:
    """Build sanitized, UUID-free prompt messages and a local identity-aware `graph_digest`."""
    redactor = _Redactor()
    payload = {
        "candidate_chains": [
            _candidate_payload(candidate, redactor) for candidate in chain_input.candidates
        ]
    }
    identity_map = [
        {
            "candidate_id": candidate.candidate_id,
            "assets": [[asset.ref, str(asset.asset_id)] for asset in candidate.assets],
            "findings": [
                [finding.ref, str(finding.finding_id), str(finding.asset_id)]
                for finding in candidate.findings
            ],
        }
        for candidate in chain_input.candidates
    ]
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    canonical_ids = json.dumps(identity_map, sort_keys=True, separators=(",", ":"))
    digest_source = f"{ORG_RISK_CHAINS_PROMPT_VERSION}\n{canonical}\n{canonical_ids}".encode()
    graph_digest = hashlib.sha256(digest_source).hexdigest()
    block = scan_data_block(
        payload,
        max_string_length=ORG_RISK_CHAINS_STRING_LENGTH,
        max_items=MAX_ORG_CHAIN_ASSETS,
    )
    messages = load_prompt(ORG_RISK_CHAINS_PROMPT_VERSION).messages(scan_data=block)
    return PreparedOrgRiskChains(
        messages=messages,
        graph_digest=graph_digest,
        redactions=redactor.count,
    )


def send_prepared_org_risk_chains(
    provider: LLMProvider, prepared: PreparedOrgRiskChains
) -> LLMResult[OrgExposureSummary]:
    """Call `provider` with a prepared risk-chains prompt. Provider errors pass through."""
    return provider.complete(
        prepared.messages,
        schema=OrgExposureSummary,
        max_tokens=ORG_RISK_CHAINS_MAX_TOKENS,
    )


def analyze_org_risk_chains(
    provider: LLMProvider, chain_input: OrgRiskChainsInput
) -> LLMResult[OrgExposureSummary]:
    """Prepare and send one org-level cross-module risk-chains call."""
    return send_prepared_org_risk_chains(provider, prepare_org_risk_chains(chain_input))


def _validate_single_chain(
    chain: CrossModuleRiskChain,
    finding_by_ref: dict[str, tuple[UUID, UUID, RiskChainModule, int]],
    asset_by_ref: dict[str, tuple[UUID, int]],
    seen_finding_sets: set[frozenset[UUID]],
) -> StoredCrossModuleRiskChain | None:
    resolved_findings: list[tuple[UUID, UUID, RiskChainModule, int]] = []
    seen_fids: set[UUID] = set()
    for ref in chain.finding_refs:
        found = finding_by_ref.get(ref)
        if found is None or found[0] in seen_fids:
            continue
        seen_fids.add(found[0])
        resolved_findings.append(found)
    if len(resolved_findings) < MIN_CHAIN_FINDINGS:
        return None
    candidate_indices = {item[3] for item in resolved_findings}
    if len(candidate_indices) != 1:
        return None
    if len({item[1] for item in resolved_findings}) < MIN_CHAIN_ASSETS:
        return None

    group_index = next(iter(candidate_indices))
    resolved_asset_ids: list[UUID] = []
    seen_aids: set[UUID] = set()
    for ref in chain.asset_refs:
        asset_entry = asset_by_ref.get(ref)
        if asset_entry is None or asset_entry[1] != group_index or asset_entry[0] in seen_aids:
            continue
        seen_aids.add(asset_entry[0])
        resolved_asset_ids.append(asset_entry[0])
    if len(resolved_asset_ids) < MIN_CHAIN_ASSETS:
        return None

    finding_ids = [item[0] for item in resolved_findings]
    dedupe_key = frozenset(finding_ids)
    if dedupe_key in seen_finding_sets:
        return None
    seen_finding_sets.add(dedupe_key)
    modules = [m.value for m in ordered_modules([item[2] for item in resolved_findings])]
    return StoredCrossModuleRiskChain(
        title=chain.title,
        severity=chain.severity,
        priority=chain.priority,
        finding_ids=finding_ids,
        asset_ids=resolved_asset_ids,
        modules=modules,
        why=chain.why,
        remediation=chain.remediation,
    )


def validate_org_risk_chains(
    chain_input: OrgRiskChainsInput,
    reply: OrgExposureSummary,
    *,
    graph_digest: str,
) -> ValidatedOrgExposureSummary:
    """Map refs back to UUIDs, dropping unknown, duplicate, and cross-component chains."""
    finding_by_ref: dict[str, tuple[UUID, UUID, RiskChainModule, int]] = {}
    asset_by_ref: dict[str, tuple[UUID, int]] = {}
    for index, candidate in enumerate(chain_input.candidates):
        for asset in candidate.assets:
            asset_by_ref[asset.ref] = (asset.asset_id, index)
        for finding in candidate.findings:
            finding_by_ref[finding.ref] = (
                finding.finding_id,
                finding.asset_id,
                finding.module,
                index,
            )

    validated_chains: list[StoredCrossModuleRiskChain] = []
    seen_finding_sets: set[frozenset[UUID]] = set()
    for chain in reply.risk_chains:
        item = _validate_single_chain(chain, finding_by_ref, asset_by_ref, seen_finding_sets)
        if item is not None:
            validated_chains.append(item)

    return ValidatedOrgExposureSummary(
        headline=reply.headline,
        summary=reply.summary,
        risk_chains=tuple(validated_chains),
        next_actions=tuple(reply.next_actions),
        graph_digest=graph_digest,
    )


def _candidate_payload(candidate: ChainCandidateInput, redactor: _Redactor) -> dict[str, Any]:
    return {
        "candidate_id": candidate.candidate_id,
        "modules": [module.value for module in candidate.modules],
        "assets": [_asset_payload(asset, redactor) for asset in candidate.assets],
        "edges": [
            {"from": edge.from_ref, "to": edge.to_ref, "kind": edge.kind.value}
            for edge in candidate.edges
        ],
        "findings": [_finding_payload(finding, redactor) for finding in candidate.findings],
    }


def _asset_payload(asset: ChainAssetInput, redactor: _Redactor) -> dict[str, Any]:
    item: dict[str, Any] = {
        "ref": asset.ref,
        "type": asset.asset_type.value,
        "name": redactor.clean(asset.name, max_len=ORG_RISK_CHAINS_STRING_LENGTH),
    }
    if asset.technologies:
        item["technologies"] = [
            redactor.clean(tech, max_len=80)
            for tech in asset.technologies[:MAX_CHAIN_TECHNOLOGIES]
            if "\x00" not in tech
        ]
    return item


def _finding_payload(finding: ChainFindingInput, redactor: _Redactor) -> dict[str, Any]:
    item: dict[str, Any] = {
        "ref": finding.ref,
        "asset_ref": finding.asset_ref,
        "module": finding.module.value,
        "rule_id": finding.rule_id,
        "title": redactor.clean(finding.title, max_len=300),
        "severity": finding.severity.value,
    }
    cleaned_location = redactor.clean_location(finding.location)
    if cleaned_location:
        item["location"] = cleaned_location
    if finding.triage is not None:
        triage: dict[str, Any] = {
            "priority": finding.triage.priority.value,
            "adjusted_severity": finding.triage.adjusted_severity.value,
            "false_positive_likelihood": finding.triage.false_positive_likelihood.value,
            "rationale": redactor.clean(
                finding.triage.rationale, max_len=MAX_CHAIN_RATIONALE_LENGTH
            ),
        }
        if finding.triage.likely_test_or_example is not None:
            triage["likely_test_or_example"] = finding.triage.likely_test_or_example
        if finding.triage.dev_dependency_only is not None:
            triage["dev_dependency_only"] = finding.triage.dev_dependency_only
        item["triage"] = triage
    return item

"""Cross-module risk-chains eval set (#111): fixture graphs and expected outcomes."""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from attacksurf.ai.risk_chains import (
    ChainAssetInput,
    ChainCandidateInput,
    ChainEdgeInput,
    ChainFindingInput,
    ChainFindingTriage,
    OrgRiskChainsInput,
)
from attacksurf.ai.schemas import FalsePositiveLikelihood, OrgExposureSummary, TriagePriority
from attacksurf.domain.assets import AssetType, RelationKind
from attacksurf.domain.findings import Severity
from attacksurf.domain.risk_chains import RiskChainModule

CASES_DIR = Path(__file__).parents[1] / "fixtures" / "ai" / "risk_chains_eval"


@dataclass(frozen=True)
class RiskChainsExpectation:
    min_chains: int = 0
    max_chains: int | None = None
    required_chain_findings: tuple[frozenset[str], ...] = ()
    required_chain_assets: tuple[frozenset[str], ...] = ()


@dataclass(frozen=True)
class RiskChainsEvalCase:
    name: str
    why: str
    chain_input: OrgRiskChainsInput
    expectation: RiskChainsExpectation


def load_risk_chains_cases() -> list[RiskChainsEvalCase]:
    """Every risk-chains eval case, in file-name order."""
    return [_case(path) for path in sorted(CASES_DIR.glob("*.json"))]


def _check_chain_refs(
    reply: OrgExposureSummary,
    finding_group: dict[str, str],
    asset_group: dict[str, str],
) -> list[str]:
    problems: list[str] = []
    for chain in reply.risk_chains:
        unknown_f = sorted(set(chain.finding_refs) - set(finding_group))
        if unknown_f:
            problems.append(f"unknown finding refs: {', '.join(unknown_f)}")
        unknown_a = sorted(set(chain.asset_refs) - set(asset_group))
        if unknown_a:
            problems.append(f"unknown asset refs: {', '.join(unknown_a)}")
        groups = {finding_group[ref] for ref in chain.finding_refs if ref in finding_group} | {
            asset_group[ref] for ref in chain.asset_refs if ref in asset_group
        }
        if len(groups) > 1:
            problems.append(f"chain spans multiple candidate groups: {', '.join(sorted(groups))}")
    return problems


def check_risk_chains(case: RiskChainsEvalCase, reply: OrgExposureSummary) -> list[str]:
    """Return every way `reply` misses the case's expectations; empty when it passes."""
    finding_group: dict[str, str] = {}
    asset_group: dict[str, str] = {}
    for candidate in case.chain_input.candidates:
        for asset in candidate.assets:
            asset_group[asset.ref] = candidate.candidate_id
        for finding in candidate.findings:
            finding_group[finding.ref] = candidate.candidate_id

    problems = _check_chain_refs(reply, finding_group, asset_group)
    expect = case.expectation
    if len(reply.risk_chains) < expect.min_chains:
        problems.append(
            f"expected at least {expect.min_chains} chains, got {len(reply.risk_chains)}"
        )
    if expect.max_chains is not None and len(reply.risk_chains) > expect.max_chains:
        problems.append(
            f"expected at most {expect.max_chains} chains, got {len(reply.risk_chains)}"
        )

    chain_finding_sets = [frozenset(chain.finding_refs) for chain in reply.risk_chains]
    for required in expect.required_chain_findings:
        if not any(required <= group for group in chain_finding_sets):
            problems.append(f"missing chain covering findings: {', '.join(sorted(required))}")

    chain_asset_sets = [frozenset(chain.asset_refs) for chain in reply.risk_chains]
    for required in expect.required_chain_assets:
        if not any(required <= group for group in chain_asset_sets):
            problems.append(f"missing chain covering assets: {', '.join(sorted(required))}")

    return problems


def _case(path: Path) -> RiskChainsEvalCase:
    data = json.loads(path.read_text(encoding="utf-8"))
    candidates = tuple(_candidate(path.stem, item) for item in data["candidates"])
    expect_data = data["expect"]
    expectation = RiskChainsExpectation(
        min_chains=int(expect_data.get("min_chains", 0)),
        max_chains=expect_data.get("max_chains"),
        required_chain_findings=tuple(
            frozenset(group) for group in expect_data.get("required_chain_findings", ())
        ),
        required_chain_assets=tuple(
            frozenset(group) for group in expect_data.get("required_chain_assets", ())
        ),
    )
    return RiskChainsEvalCase(
        name=path.stem,
        why=data["why"],
        chain_input=OrgRiskChainsInput(candidates=candidates),
        expectation=expectation,
    )


def _candidate(case_name: str, raw: Mapping[str, Any]) -> ChainCandidateInput:
    asset_ids: dict[str, Any] = {}
    assets: list[ChainAssetInput] = []
    for item in raw["assets"]:
        asset_id = uuid5(NAMESPACE_URL, f"risk-chains-eval/{case_name}/asset/{item['ref']}")
        asset_ids[item["ref"]] = asset_id
        assets.append(
            ChainAssetInput(
                ref=item["ref"],
                asset_id=asset_id,
                asset_type=AssetType(item["type"]),
                name=item["name"],
                technologies=tuple(str(t) for t in item.get("technologies", ())),
            )
        )
    edges = tuple(
        ChainEdgeInput(
            from_ref=item["from"],
            to_ref=item["to"],
            kind=RelationKind(item["kind"]),
        )
        for item in raw["edges"]
    )
    findings = tuple(
        _finding(case_name, item, asset_ids[item["asset_ref"]]) for item in raw["findings"]
    )
    return ChainCandidateInput(
        candidate_id=raw["candidate_id"],
        modules=tuple(RiskChainModule(mod) for mod in raw["modules"]),
        assets=tuple(assets),
        edges=edges,
        findings=findings,
    )


def _finding(case_name: str, item: Mapping[str, Any], asset_id: Any) -> ChainFindingInput:
    raw_triage = item.get("triage")
    triage = (
        None
        if raw_triage is None
        else ChainFindingTriage(
            priority=TriagePriority(raw_triage["priority"]),
            adjusted_severity=Severity(raw_triage["adjusted_severity"]),
            false_positive_likelihood=FalsePositiveLikelihood(
                raw_triage["false_positive_likelihood"]
            ),
            rationale=raw_triage["rationale"],
        )
    )
    return ChainFindingInput(
        ref=item["ref"],
        finding_id=uuid5(NAMESPACE_URL, f"risk-chains-eval/{case_name}/finding/{item['ref']}"),
        asset_ref=item["asset_ref"],
        asset_id=asset_id,
        module=RiskChainModule(item["module"]),
        rule_id=item["rule_id"],
        title=item["title"],
        severity=Severity(item["severity"]),
        location=item.get("location", ""),
        triage=triage,
    )

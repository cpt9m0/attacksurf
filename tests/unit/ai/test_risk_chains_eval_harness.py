"""Offline harness checks for the cross-module risk-chains eval fixtures (#111)."""

from attacksurf.ai.risk_chains import prepare_org_risk_chains
from attacksurf.ai.schemas import CrossModuleRiskChain, OrgExposureSummary, TriagePriority
from attacksurf.domain.findings import Severity
from tests.eval.risk_chains_cases import check_risk_chains, load_risk_chains_cases


def test_all_risk_chains_eval_cases_load_and_build_valid_prompts() -> None:
    cases = load_risk_chains_cases()
    assert len(cases) >= 4
    names = {case.name for case in cases}
    assert {
        "repo_subdomain_url_chain",
        "binary_cleartext_web_chain",
        "shared_ip_multi_module_chain",
        "unrelated_low_noise",
    } <= names
    for case in cases:
        prepared = prepare_org_risk_chains(case.chain_input)
        assert prepared.graph_digest
        assert "<scan_data>" in prepared.messages[1].content


def test_check_risk_chains_passes_expected_and_catches_bad_refs() -> None:
    case = next(c for c in load_risk_chains_cases() if c.name == "repo_subdomain_url_chain")
    good = OrgExposureSummary(
        headline="Key leak compounds with KEV CVE.",
        summary="Connected code and web findings.",
        risk_chains=[
            CrossModuleRiskChain(
                title="Repo key to KEV API",
                severity=Severity.CRITICAL,
                priority=TriagePriority.P1,
                finding_refs=["F1", "F2"],
                asset_refs=["A1", "A2", "A3"],
                why="Exposed key targets KEV endpoint.",
                remediation="Rotate key and patch Jenkins.",
            )
        ],
        next_actions=["Rotate API key."],
    )
    assert check_risk_chains(case, good) == []

    bad = OrgExposureSummary(
        headline="Bad refs",
        summary="Includes hallucinated refs.",
        risk_chains=[
            CrossModuleRiskChain(
                title="Invented",
                severity=Severity.HIGH,
                priority=TriagePriority.P2,
                finding_refs=["F1", "F99"],
                asset_refs=["A1", "A99"],
                why="Bad.",
                remediation="None.",
            )
        ],
        next_actions=[],
    )
    problems = check_risk_chains(case, bad)
    assert any("unknown finding refs: F99" in p for p in problems)
    assert any("unknown asset refs: A99" in p for p in problems)

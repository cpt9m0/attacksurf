"""Cross-module risk-chains eval set against the provider in `.env` (`make eval`; `llm_live`)."""

import pytest

from attacksurf.ai.config import resolve_llm_config
from attacksurf.ai.factory import build_provider
from attacksurf.ai.risk_chains import ORG_RISK_CHAINS_PROMPT_VERSION, analyze_org_risk_chains
from attacksurf.config import Settings
from tests.eval.risk_chains_cases import (
    RiskChainsEvalCase,
    check_risk_chains,
    load_risk_chains_cases,
)

pytestmark = pytest.mark.llm_live


@pytest.mark.parametrize("case", load_risk_chains_cases(), ids=lambda case: case.name)
def test_the_model_identifies_expected_risk_chains(case: RiskChainsEvalCase) -> None:
    config = resolve_llm_config(None, Settings())
    assert config is not None

    result = analyze_org_risk_chains(build_provider(config), case.chain_input)

    problems = check_risk_chains(case, result.parsed)
    outcome = "pass" if not problems else "FAIL: " + "; ".join(problems)
    print(f"\n{case.name} [{config.model}, {ORG_RISK_CHAINS_PROMPT_VERSION}]: {outcome}")
    assert not problems, case.why

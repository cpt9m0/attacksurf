"""Binary hardening rule catalog tests (#102)."""

import pytest

from attacksurf.domain.findings import Severity
from attacksurf.domain.rules import RULES, get_rule, is_valid_rule_id
from attacksurf.domain.rules.binary import BINARY_RULES

EXPECTED_IDS = frozenset(
    {
        "binary.hardening.no_pie",
        "binary.hardening.no_nx",
        "binary.hardening.no_relro",
        "binary.hardening.partial_relro",
        "binary.hardening.no_stack_canary",
        "binary.hardening.no_fortify",
        "binary.hardening.unsafe_rpath",
        "binary.hardening.no_dynamic_base",
        "binary.hardening.no_high_entropy_va",
        "binary.hardening.no_cfg",
        "binary.hardening.unsigned",
        "binary.hardening.no_hardened_runtime",
        "binary.hardening.get_task_allow",
        "binary.components.known_vulnerable",
    }
)


def test_binary_rules_are_registered_in_catalog() -> None:
    assert {rule.id for rule in BINARY_RULES} == EXPECTED_IDS
    for rule_id in EXPECTED_IDS:
        assert is_valid_rule_id(rule_id)
        rule = get_rule(rule_id, RULES)
        if rule_id == "binary.components.known_vulnerable":
            assert rule.default_severity is Severity.MEDIUM
        else:
            assert rule.default_severity in {Severity.LOW, Severity.INFO}


def test_unsafe_rpath_remediation_keeps_literal_origin() -> None:
    rule = get_rule("binary.hardening.unsafe_rpath", RULES)
    rendered = rule.render_remediation(
        {"target": "sha256:abcd", "paths": "/tmp/evil"}  # noqa: S108
    )
    assert "$ORIGIN" in rendered
    assert "$$ORIGIN" not in rendered
    assert "/tmp/evil" in rendered  # noqa: S108


@pytest.mark.parametrize("rule_id", sorted(EXPECTED_IDS))
def test_every_binary_rule_renders_target_placeholder(rule_id: str) -> None:
    rule = get_rule(rule_id, RULES)
    rendered = rule.render_remediation(
        {
            "target": "sha256:deadbeef",
            "paths": ".",
            "product": "OpenSSL",
            "version": "1.0.2k",
            "cve_summary": "CVE-2022-0778",
        }
    )
    assert "sha256:deadbeef" in rendered
    if rule_id == "binary.components.known_vulnerable":
        assert "OpenSSL" in rendered
        assert "1.0.2k" in rendered
        assert "CVE-2022-0778" in rendered

"""The triage eval set (ADR 0029): fixture batches, and the judgments a good model must give.

Each case in `tests/fixtures/ai/triage_eval/` is one asset's batch plus, per finding ref, the
priorities, false-positive likelihoods and severity range that count as a pass. Ranges, not
exact answers: models phrase and weigh things differently, but a dangling CNAME is never a P4.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from attacksurf.ai.schemas import (
    CodeFindingTriage,
    FalsePositiveLikelihood,
    TriagePriority,
)
from attacksurf.ai.triage import (
    AnyTriageReply,
    BinaryComponent,
    BinaryContext,
    BinarySliceSummary,
    RelatedFinding,
    TriageBatch,
    TriageEvidence,
    TriageFinding,
    WebContext,
    WebTechnology,
    extract_binary_hints,
    extract_host_hints,
    match_results,
)
from attacksurf.domain.assets import AssetType
from attacksurf.domain.findings import SEVERITY_RANK, Confidence, EvidenceKind, Severity

CASES_DIR = Path(__file__).parents[1] / "fixtures" / "ai" / "triage_eval"


@dataclass(frozen=True)
class Expectation:
    priorities: frozenset[TriagePriority]
    false_positive: frozenset[FalsePositiveLikelihood]
    severity_at_least: Severity = Severity.INFO
    severity_at_most: Severity = Severity.CRITICAL
    likely_test_or_example: bool | None = None
    dev_dependency_only: bool | None = None


@dataclass(frozen=True)
class EvalCase:
    name: str
    why: str
    batch: TriageBatch
    expectations: Mapping[str, Expectation]


def load_cases() -> list[EvalCase]:
    """Every case, in file-name order."""
    return [_case(path) for path in sorted(CASES_DIR.glob("*.json"))]


def check(case: EvalCase, reply: AnyTriageReply) -> list[str]:
    """Every way `reply` misses the case's expectations; empty when it passes."""
    judgments = match_results(case.batch, reply)
    problems: list[str] = []
    for ref, expect in case.expectations.items():
        judgment = judgments.get(ref)
        if judgment is None:
            problems.append(f"{ref}: no judgment")
            continue
        if judgment.priority not in expect.priorities:
            problems.append(
                f"{ref}: priority {judgment.priority}, expected {_listed(expect.priorities)}"
            )
        if judgment.false_positive_likelihood not in expect.false_positive:
            problems.append(
                f"{ref}: false positive {judgment.false_positive_likelihood}, "
                f"expected {_listed(expect.false_positive)}"
            )
        rank = SEVERITY_RANK[judgment.adjusted_severity]
        if (
            not SEVERITY_RANK[expect.severity_at_least]
            <= rank
            <= SEVERITY_RANK[expect.severity_at_most]
        ):
            problems.append(
                f"{ref}: severity {judgment.adjusted_severity}, expected "
                f"{expect.severity_at_least} to {expect.severity_at_most}"
            )
        if isinstance(judgment, CodeFindingTriage):
            if (
                expect.likely_test_or_example is not None
                and judgment.likely_test_or_example != expect.likely_test_or_example
            ):
                problems.append(
                    f"{ref}: likely_test_or_example {judgment.likely_test_or_example}, "
                    f"expected {expect.likely_test_or_example}"
                )
            if (
                expect.dev_dependency_only is not None
                and judgment.dev_dependency_only != expect.dev_dependency_only
            ):
                problems.append(
                    f"{ref}: dev_dependency_only {judgment.dev_dependency_only}, "
                    f"expected {expect.dev_dependency_only}"
                )
    return problems


def _web_context(item: Mapping[str, Any] | None) -> WebContext | None:
    if item is None:
        return None
    host = str(item.get("host", ""))
    host_hints = (
        tuple(str(h) for h in item["host_hints"])
        if "host_hints" in item
        else extract_host_hints(host)
    )
    technologies = tuple(
        WebTechnology(
            name=str(tech["name"]),
            version=str(tech["version"]) if tech.get("version") is not None else None,
            categories=tuple(str(c) for c in tech.get("categories", ())),
        )
        for tech in item.get("technologies", ())
    )
    other_findings = tuple(
        RelatedFinding(
            rule_id=str(other["rule_id"]),
            title=str(other["title"]),
            severity=Severity(other["severity"]),
            location=str(other.get("location", "")),
        )
        for other in item.get("other_findings", ())
    )
    return WebContext(
        host=host,
        host_hints=host_hints,
        status_code=item.get("status_code"),
        title=str(item.get("title", "")),
        content_type=str(item.get("content_type", "")),
        headers={str(k): str(v) for k, v in item.get("headers", {}).items()},
        technologies=technologies,
        other_findings=other_findings,
    )


def _binary_context(
    item: Mapping[str, Any] | None, *, finding_rule_ids: tuple[str, ...] = ()
) -> BinaryContext | None:
    if item is None:
        return None
    fmt = str(item.get("format", "unknown"))
    platform = str(item.get("platform", "unknown"))
    filename = str(item.get("filename", ""))
    package_id = str(item["package_id"]) if item.get("package_id") is not None else None
    version = str(item["version"]) if item.get("version") is not None else None
    slices = tuple(
        BinarySliceSummary(
            format=str(sl.get("format", fmt)),
            arch=str(sl.get("arch", "")),
            bitness=int(sl.get("bitness", 0)),
            file_type=str(sl.get("file_type", "")),
            abi=str(sl["abi"]) if sl.get("abi") is not None else None,
            path=str(sl["path"]) if sl.get("path") is not None else None,
            stripped=bool(sl.get("stripped", False)),
            signed=bool(sl.get("signed", False)),
            hardening=dict(sl.get("hardening", {})),
        )
        for sl in item.get("slices", ())
    )
    libraries = tuple(str(lib) for lib in item.get("libraries", ()))
    components = tuple(
        BinaryComponent(
            name=str(comp["name"]),
            version=str(comp["version"]) if comp.get("version") is not None else None,
            source=str(comp.get("source", "")),
            evidence=str(comp.get("evidence", "")),
        )
        for comp in item.get("components", ())
    )
    permissions = tuple(str(perm) for perm in item.get("permissions", ()))
    dangerous_permissions = tuple(str(perm) for perm in item.get("dangerous_permissions", ()))
    sdks = tuple(str(sdk) for sdk in item.get("sdks", ()))
    signing_summary = dict(item.get("signing_summary", {}))
    mobile_flags = dict(item.get("mobile_flags", {}))
    other_findings = tuple(
        RelatedFinding(
            rule_id=str(other["rule_id"]),
            title=str(other["title"]),
            severity=Severity(other["severity"]),
            location=str(other.get("location", "")),
        )
        for other in item.get("other_findings", ())
    )
    derived_app, derived_build = extract_binary_hints(
        fmt=fmt,
        slices=slices,
        libraries=libraries,
        components=components,
        permissions=permissions,
        dangerous_permissions=dangerous_permissions,
        sdks=sdks,
        signing_summary=signing_summary,
        mobile_flags=mobile_flags,
        filename=filename,
        rule_ids=tuple(sorted({*finding_rule_ids, *(other.rule_id for other in other_findings)})),
    )
    app_hints = tuple(str(h) for h in item["app_hints"]) if "app_hints" in item else derived_app
    build_hints = (
        tuple(str(h) for h in item["build_hints"]) if "build_hints" in item else derived_build
    )
    return BinaryContext(
        format=fmt,
        platform=platform,
        filename=filename,
        package_id=package_id,
        version=version,
        app_hints=app_hints,
        build_hints=build_hints,
        slices=slices,
        libraries=libraries,
        components=components,
        permissions=permissions,
        dangerous_permissions=dangerous_permissions,
        sdks=sdks,
        signing_summary=signing_summary,
        mobile_flags=mobile_flags,
        other_findings=other_findings,
    )


def _case(path: Path) -> EvalCase:
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = tuple(_finding(item) for item in data["findings"])
    batch = TriageBatch(
        asset_value=data["asset"]["value"],
        asset_type=AssetType(data["asset"]["type"]),
        findings=findings,
        web_context=_web_context(data.get("web_context")),
        binary_context=_binary_context(
            data.get("binary_context"),
            finding_rule_ids=tuple(f.rule_id for f in findings),
        ),
        code_snippets=bool(data.get("code_snippets", False)),
    )
    return EvalCase(
        name=path.stem,
        why=data["why"],
        batch=batch,
        expectations={ref: _expectation(item) for ref, item in data["expect"].items()},
    )


def _finding(item: Mapping[str, Any]) -> TriageFinding:
    return TriageFinding(
        ref=item["ref"],
        rule_id=item["rule_id"],
        title=item["title"],
        description=item["description"],
        severity=Severity(item["severity"]),
        confidence=Confidence(item["confidence"]),
        location=item["location"],
        evidence=tuple(
            TriageEvidence(EvidenceKind(evidence["kind"]), evidence["data"])
            for evidence in item["evidence"]
        ),
    )


def _expectation(item: Mapping[str, Any]) -> Expectation:
    return Expectation(
        priorities=frozenset(TriagePriority(value) for value in item["priority"]),
        false_positive=frozenset(
            FalsePositiveLikelihood(value) for value in item["false_positive"]
        ),
        severity_at_least=Severity(item.get("severity_at_least", Severity.INFO)),
        severity_at_most=Severity(item.get("severity_at_most", Severity.CRITICAL)),
        likely_test_or_example=item.get("likely_test_or_example"),
        dev_dependency_only=item.get("dev_dependency_only"),
    )


def _listed(values: frozenset[TriagePriority] | frozenset[FalsePositiveLikelihood]) -> str:
    return " or ".join(sorted(values))

"""Repository risk summary contract and input types (#100, ADR 0042).

Builds a bounded, redacted `RepoSummaryInput` from scanner inventory facts and prioritized
findings (no raw code snippets, no database IDs in the prompt), calls the LLM with
`repo_summary/v1`, and maps `F1`..`F25` references back to real finding UUIDs.
"""

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from attacksurf.ai.prompts import load_prompt
from attacksurf.ai.redaction import redact_text
from attacksurf.ai.schemas import (
    FINDING_REF_PATTERN,
    FalsePositiveLikelihood,
    RepoSummary,
    StoredKeyRisk,
    StoredRepoSummary,
    StoredSecretRotation,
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

REPO_SUMMARY_PROMPT_VERSION = "repo_summary/v1"
REPO_SUMMARY_MAX_TOKENS = SUMMARY_MAX_TOKENS
MAX_REPO_SUMMARY_FINDINGS = 25
MAX_REPO_SUMMARY_LANGUAGES = 12
MAX_REPO_SUMMARY_ECOSYSTEMS = 12
MAX_REPO_SUMMARY_FRAMEWORKS = 20
MAX_REPO_SUMMARY_MANIFESTS = 20
MAX_REPO_SUMMARY_ENTRYPOINTS = 15
MAX_REPO_SUMMARY_DEPLOY_TARGETS = 15
MAX_REPO_SUMMARY_LINKED_ASSETS = 20
MAX_REPO_SUMMARY_EXTERNAL_REFS = 20
MAX_REPO_SUMMARY_RATIONALE_LENGTH = 300
MAX_REPO_SUMMARY_LOCATION_LENGTH = 200
REPO_SUMMARY_STRING_LENGTH = 500

_FINDING_REF = re.compile(FINDING_REF_PATTERN)


@dataclass(frozen=True)
class RepoEntrypoint:
    """One Dockerfile/container entrypoint and exposed ports from `config_scan` inventory."""

    path: str
    exposed_ports: tuple[str, ...] = ()
    command: str | None = None


@dataclass(frozen=True)
class RepoDeployTarget:
    """One CI/CD workflow job deployment target or environment."""

    path: str
    job: str
    environment: str | None = None
    actions: tuple[str, ...] = ()


@dataclass(frozen=True)
class RepoFacts:
    """Scanner-observed repository facts (never raw code)."""

    files: int | None = None
    total_bytes: int | None = None
    languages: tuple[str, ...] = ()
    ecosystems: tuple[str, ...] = ()
    frameworks: tuple[str, ...] = ()
    manifests: tuple[str, ...] = ()
    entrypoints: tuple[RepoEntrypoint, ...] = ()
    ci_deploy_targets: tuple[RepoDeployTarget, ...] = ()
    linked_assets: tuple[str, ...] = ()
    external_references: tuple[str, ...] = ()
    history_scanned: bool = False


@dataclass(frozen=True)
class RepoSummaryFindingTriage:
    """Current (non-stale) AI triage context carried into the repo summary prompt."""

    priority: TriagePriority
    adjusted_severity: Severity
    false_positive_likelihood: FalsePositiveLikelihood
    rationale: str
    likely_test_or_example: bool | None = None
    dev_dependency_only: bool | None = None


@dataclass(frozen=True)
class RepoSummaryFinding:
    """One repository finding observed by the scan, with no raw code snippets."""

    ref: str
    finding_id: UUID
    rule_id: str
    category: str
    title: str
    severity: Severity
    location: str
    triage: RepoSummaryFindingTriage | None = None


@dataclass(frozen=True)
class RepoSummaryInput:
    """Everything one repository risk summary call may see."""

    repo_name: str
    source: str
    revision: str | None
    facts: RepoFacts
    changes: SummaryDiff | None
    findings: tuple[RepoSummaryFinding, ...]

    def __post_init__(self) -> None:
        if len(self.findings) > MAX_REPO_SUMMARY_FINDINGS:
            raise ValueError(
                f"a repo summary input holds at most {MAX_REPO_SUMMARY_FINDINGS} findings"
            )
        finding_refs = [finding.ref for finding in self.findings]
        if not all(_FINDING_REF.fullmatch(ref) for ref in finding_refs):
            raise ValueError("finding refs must be F1 to F99")
        if len(set(finding_refs)) != len(finding_refs):
            raise ValueError("finding refs must be unique within a repo summary input")


@dataclass(frozen=True)
class ValidatedRepoSummary:
    """A `RepoSummary` with refs mapped to real finding IDs and invalid refs dropped."""

    headline: str
    overview: str
    exposed_surfaces: str
    top_risks: tuple[StoredKeyRisk, ...]
    secrets_to_rotate: tuple[StoredSecretRotation, ...]
    changes: str
    next_actions: tuple[str, ...]

    def to_stored(
        self,
        *,
        prompt_version: str,
        config: LLMConfig,
        generated_at: datetime,
    ) -> StoredRepoSummary:
        """Build the `StoredRepoSummary` record to persist on `Scan.ai_summary`."""
        return StoredRepoSummary(
            headline=self.headline,
            overview=self.overview,
            exposed_surfaces=self.exposed_surfaces,
            top_risks=list(self.top_risks),
            secrets_to_rotate=list(self.secrets_to_rotate),
            changes=self.changes,
            next_actions=list(self.next_actions),
            prompt_version=prompt_version,
            provider=config.provider,
            model=config.model,
            generated_at=generated_at,
        )


def _safe_text(value: str, limit: int) -> str:
    return cap(redact_text(value).text, limit)


def build_repo_summary_messages(summary_input: RepoSummaryInput) -> list[Message]:
    """The released repo summary prompt with redacted scanner facts (no DB IDs, no snippets)."""
    payload = {
        "repository": {
            "name": _safe_text(summary_input.repo_name, 200),
            "source": summary_input.source,
            "revision": summary_input.revision,
        },
        "facts": _facts_payload(summary_input.facts),
        "changes": None if summary_input.changes is None else diff_payload(summary_input.changes),
        "findings": [_finding_payload(finding) for finding in summary_input.findings],
    }
    block = scan_data_block(
        payload,
        max_string_length=REPO_SUMMARY_STRING_LENGTH,
        max_items=max(MAX_REPO_SUMMARY_FINDINGS, MAX_REPO_SUMMARY_MANIFESTS, 50),
    )
    return load_prompt(REPO_SUMMARY_PROMPT_VERSION).messages(scan_data=block)


def summarize_repo(
    provider: LLMProvider, summary_input: RepoSummaryInput
) -> LLMResult[RepoSummary]:
    """One repository risk summary call for `summary_input`."""
    return provider.complete(
        build_repo_summary_messages(summary_input),
        schema=RepoSummary,
        max_tokens=REPO_SUMMARY_MAX_TOKENS,
    )


def validate_repo_summary(
    summary_input: RepoSummaryInput, reply: RepoSummary
) -> ValidatedRepoSummary:
    """Map refs to real finding IDs, dropping unknown, duplicate, and non-secret rotation refs."""
    by_ref = {finding.ref: finding for finding in summary_input.findings}

    top_risks: list[StoredKeyRisk] = []
    seen_risks: set[str] = set()
    for risk in reply.top_risks:
        finding = by_ref.get(risk.finding_ref)
        if finding is None or risk.finding_ref in seen_risks:
            continue
        seen_risks.add(risk.finding_ref)
        top_risks.append(StoredKeyRisk(finding_id=finding.finding_id, why=risk.why))

    secrets_to_rotate: list[StoredSecretRotation] = []
    seen_secrets: set[str] = set()
    for item in reply.secrets_to_rotate:
        finding = by_ref.get(item.finding_ref)
        if finding is None or finding.category != "secrets" or item.finding_ref in seen_secrets:
            continue
        seen_secrets.add(item.finding_ref)
        secrets_to_rotate.append(
            StoredSecretRotation(
                finding_id=finding.finding_id,
                target=item.target,
                urgency=item.urgency,
            )
        )

    return ValidatedRepoSummary(
        headline=reply.headline,
        overview=reply.overview,
        exposed_surfaces=reply.exposed_surfaces,
        top_risks=tuple(top_risks),
        secrets_to_rotate=tuple(secrets_to_rotate),
        changes=reply.changes,
        next_actions=tuple(reply.next_actions),
    )


def _facts_payload(facts: RepoFacts) -> dict[str, Any]:
    return {
        "files": facts.files,
        "total_bytes": facts.total_bytes,
        "history_scanned": facts.history_scanned,
        "languages": list(facts.languages[:MAX_REPO_SUMMARY_LANGUAGES]),
        "ecosystems": list(facts.ecosystems[:MAX_REPO_SUMMARY_ECOSYSTEMS]),
        "frameworks": list(facts.frameworks[:MAX_REPO_SUMMARY_FRAMEWORKS]),
        "manifests": [
            _safe_text(path, MAX_REPO_SUMMARY_LOCATION_LENGTH)
            for path in facts.manifests[:MAX_REPO_SUMMARY_MANIFESTS]
        ],
        "entrypoints": [
            {
                "path": _safe_text(ep.path, MAX_REPO_SUMMARY_LOCATION_LENGTH),
                "exposed_ports": list(ep.exposed_ports[:8]),
                **({"command": _safe_text(ep.command, 64)} if ep.command is not None else {}),
            }
            for ep in facts.entrypoints[:MAX_REPO_SUMMARY_ENTRYPOINTS]
        ],
        "ci_deploy_targets": [
            {
                "path": _safe_text(target.path, MAX_REPO_SUMMARY_LOCATION_LENGTH),
                "job": _safe_text(target.job, 80),
                **(
                    {"environment": _safe_text(target.environment, 64)}
                    if target.environment is not None
                    else {}
                ),
                "actions": list(target.actions[:8]),
            }
            for target in facts.ci_deploy_targets[:MAX_REPO_SUMMARY_DEPLOY_TARGETS]
        ],
        "linked_assets": [
            _safe_text(asset, 200) for asset in facts.linked_assets[:MAX_REPO_SUMMARY_LINKED_ASSETS]
        ],
        "external_references": [
            _safe_text(ref, 200)
            for ref in facts.external_references[:MAX_REPO_SUMMARY_EXTERNAL_REFS]
        ],
    }


def _finding_payload(finding: RepoSummaryFinding) -> dict[str, Any]:
    item: dict[str, Any] = {
        "ref": finding.ref,
        "rule_id": finding.rule_id,
        "category": finding.category,
        "title": _safe_text(finding.title, 300),
        "scanner_severity": finding.severity,
        "location": _safe_text(finding.location, MAX_REPO_SUMMARY_LOCATION_LENGTH),
    }
    if finding.triage is not None:
        triage_data: dict[str, Any] = {
            "priority": finding.triage.priority,
            "adjusted_severity": finding.triage.adjusted_severity,
            "false_positive_likelihood": finding.triage.false_positive_likelihood,
            "rationale": _safe_text(finding.triage.rationale, MAX_REPO_SUMMARY_RATIONALE_LENGTH),
        }
        if finding.triage.likely_test_or_example is not None:
            triage_data["likely_test_or_example"] = finding.triage.likely_test_or_example
        if finding.triage.dev_dependency_only is not None:
            triage_data["dev_dependency_only"] = finding.triage.dev_dependency_only
        item["triage"] = triage_data
    return item

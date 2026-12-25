"""Output models of the AI features (ADR 0029): what a model must reply, and what is stored.

Field descriptions are sent with the JSON schema and guide the model, so a change to one changes
what the model sees: release it with a new prompt version.
"""

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from attacksurf.domain.findings import Confidence, Severity
from attacksurf.domain.llm import LLMConfig, ProviderKind

MAX_FINDINGS_PER_BATCH = 20
# Batch-local references (F1 to F99), never database IDs: a reply can only point at findings
# of its own batch.
FINDING_REF_PATTERN = r"^F[1-9][0-9]?$"
# Batch-local asset references (A1 to A999), never database IDs.
ASSET_REF_PATTERN = r"^A[1-9][0-9]{0,2}$"
MAX_RATIONALE_LENGTH = 600
MAX_EXPLOITABILITY_LENGTH = 600
MAX_REMEDIATION_STEPS = 5
MAX_REMEDIATION_STEP_LENGTH = 300
MAX_REACHABILITY_LENGTH = 600
MAX_FIX_SUGGESTION_LENGTH = 1500
MAX_HEADLINE_LENGTH = 200
MAX_KEY_RISKS = 5
MAX_KEY_RISK_WHY_LENGTH = 300
MAX_NOTABLE_ASSETS = 10
MAX_NOTABLE_REASON_LENGTH = 200
MAX_CHANGES_LENGTH = 600
MAX_WEB_EXPOSURE_LENGTH = 600
MAX_RISK_CHAINS = 5
MAX_CHAIN_FINDINGS = 5
MIN_CHAIN_FINDINGS = 2
MAX_CHAIN_TITLE_LENGTH = 120
MAX_CHAIN_WHY_LENGTH = 300
MAX_NEXT_ACTIONS = 5
MAX_NEXT_ACTION_LENGTH = 200
MAX_REPO_OVERVIEW_LENGTH = 600
MAX_EXPOSED_SURFACES_LENGTH = 600
MAX_SECRETS_TO_ROTATE = 10
MAX_SECRET_TARGET_LENGTH = 160
MAX_SECRET_URGENCY_LENGTH = 200
MAX_BINARY_OVERVIEW_LENGTH = 600
MAX_BINARY_CAPABILITY_LENGTH = 400
MAX_BINARY_PRIVACY_SDKS_LENGTH = 600
MAX_ORG_RISK_CHAINS = 5
MIN_CHAIN_ASSETS = 2
MAX_CHAIN_ASSETS = 8
MAX_ORG_SUMMARY_LENGTH = 600
MAX_CROSS_CHAIN_WHY_LENGTH = 400
MAX_CHAIN_REMEDIATION_LENGTH = 300
_SHA256_HEX = r"^[0-9a-f]{64}$"


# How soon to act. Comparable across batches, unlike a rank within one call.
class TriagePriority(StrEnum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class FalsePositiveLikelihood(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


# Each judgment field once, shared by the reply and the stored record.
FindingRef = Annotated[
    str,
    Field(
        pattern=FINDING_REF_PATTERN,
        description="The finding's reference exactly as given in the input, for example F1.",
    ),
]
AdjustedSeverity = Annotated[
    Severity,
    Field(
        description=(
            "Your severity for this finding given its context and evidence. It may differ from "
            "the scanner's severity."
        )
    ),
]
JudgmentConfidence = Annotated[Confidence, Field(description="How sure you are of this judgment.")]
FalsePositive = Annotated[
    FalsePositiveLikelihood,
    Field(description="How likely it is that the finding is not a real issue."),
]
Priority = Annotated[
    TriagePriority,
    Field(description="How soon to act: P1 now, P2 within days, P3 plan it, P4 when convenient."),
]
Rationale = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_RATIONALE_LENGTH,
        description="Why, in one or two sentences, based on the evidence.",
    ),
]
Exploitability = Annotated[
    str,
    Field(
        max_length=MAX_EXPLOITABILITY_LENGTH,
        description="How an attacker could use this issue, or an empty string if they cannot.",
    ),
]
RemediationSteps = Annotated[
    list[Annotated[str, Field(min_length=1, max_length=MAX_REMEDIATION_STEP_LENGTH)]],
    Field(
        max_length=MAX_REMEDIATION_STEPS,
        description="Concrete steps that fix the issue, most important first.",
    ),
]


# Docstrings of the models a reply is validated against are sent with the schema: they speak to
# the model. Extra fields are rejected, so a reply can't carry anything else (a status change,
# say) into stored data.
class FindingTriage(BaseModel):
    """Your judgment of one finding."""

    model_config = ConfigDict(extra="forbid")

    ref: FindingRef
    adjusted_severity: AdjustedSeverity
    confidence: JudgmentConfidence
    false_positive_likelihood: FalsePositive
    priority: Priority
    rationale: Rationale
    exploitability: Exploitability
    remediation_steps: RemediationSteps


class TriageReply(BaseModel):
    """Your judgments of the findings in the input."""

    model_config = ConfigDict(extra="forbid")

    findings: list[FindingTriage] = Field(
        max_length=MAX_FINDINGS_PER_BATCH,
        description="One judgment per finding in the input.",
    )


# Code triage (`triage/v3`, ADR 0037). Separate models, so the schema `triage/v2` sends for DNS
# and web findings stays byte for byte what it was.
LikelyTestOrExample = Annotated[
    bool,
    Field(
        description=(
            "True when the flagged code is a test, fixture, mock, example or documentation sample "
            "rather than code or configuration that ships."
        )
    ),
]
Reachability = Annotated[
    str,
    Field(
        max_length=MAX_REACHABILITY_LENGTH,
        description=(
            "Whether attacker-controlled input or a deployed entry point reaches the flagged code "
            "or package, based on the evidence, or an empty string if the evidence does not say."
        ),
    ),
]
DevDependencyOnly = Annotated[
    bool | None,
    Field(
        description=(
            "For dependency findings: true when only development, build or test tooling uses the "
            "package, false when it ships at runtime. Null for other findings or when unknown."
        )
    ),
]
FixSuggestion = Annotated[
    str,
    Field(
        max_length=MAX_FIX_SUGGESTION_LENGTH,
        description=(
            "Advisory description of the code or configuration change that fixes the issue. It "
            "is shown to a developer as text and never applied automatically."
        ),
    ),
]


class CodeFindingTriage(FindingTriage):
    """Your judgment of one code finding."""

    model_config = ConfigDict(extra="forbid")

    likely_test_or_example: LikelyTestOrExample
    reachability: Reachability
    dev_dependency_only: DevDependencyOnly
    fix_suggestion: FixSuggestion


class CodeTriageReply(BaseModel):
    """Your judgments of the code findings in the input."""

    model_config = ConfigDict(extra="forbid")

    findings: list[CodeFindingTriage] = Field(
        max_length=MAX_FINDINGS_PER_BATCH,
        description="One judgment per finding in the input.",
    )


class StoredTriage(BaseModel):
    """`Finding.ai_triage`: one judgment, with what produced it and the cache key it answers.

    A row that doesn't validate (written by an older version) counts as not triaged.
    """

    model_config = ConfigDict(extra="forbid")

    adjusted_severity: AdjustedSeverity
    confidence: JudgmentConfidence
    false_positive_likelihood: FalsePositive
    priority: Priority
    rationale: Rationale
    exploitability: Exploitability
    remediation_steps: RemediationSteps
    # Code triage only (`triage/v3`); defaults keep `v1`/`v2` rows valid.
    likely_test_or_example: bool | None = None
    reachability: str = Field(default="", max_length=MAX_REACHABILITY_LENGTH)
    dev_dependency_only: bool | None = None
    fix_suggestion: str = Field(default="", max_length=MAX_FIX_SUGGESTION_LENGTH)
    # Whether the judged payload carried code snippets: part of what the cache key answers.
    code_snippets: bool | None = None
    prompt_version: str = Field(min_length=1, max_length=50)
    provider: ProviderKind
    model: str = Field(min_length=1, max_length=200)  # as long as `LLMUsage.model`
    cache_key: str = Field(pattern=_SHA256_HEX)
    triaged_at: AwareDatetime

    @classmethod
    def from_judgment(
        cls,
        judgment: FindingTriage,
        *,
        prompt_version: str,
        config: LLMConfig,
        cache_key: str,
        triaged_at: datetime,
        code_snippets: bool | None = None,
    ) -> Self:
        """The record to store for `judgment`; the batch-local `ref` is dropped."""
        return cls(
            **judgment.model_dump(exclude={"ref"}),
            code_snippets=code_snippets,
            prompt_version=prompt_version,
            provider=config.provider,
            model=config.model,
            cache_key=cache_key,
            triaged_at=triaged_at,
        )


# --- Exposure summary (ADR 0030) -------------------------------------------------------------

AssetRef = Annotated[
    str,
    Field(
        pattern=ASSET_REF_PATTERN,
        description="The asset's reference exactly as given in the input, for example A1.",
    ),
]
SummaryHeadline = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_HEADLINE_LENGTH,
        description="One short sentence capturing the domain's current exposure.",
    ),
]
RiskWhy = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_KEY_RISK_WHY_LENGTH,
        description="Why this finding matters to the security team, in one or two sentences.",
    ),
]
NotableReason = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_NOTABLE_REASON_LENGTH,
        description=(
            "Why this host or URL looks sensitive or worth inspecting first (e.g. admin panel, "
            "outdated CMS, CI/CD, dev/staging, vpn, or exposed backups)."
        ),
    ),
]
WebExposure = Annotated[
    str,
    Field(
        max_length=MAX_WEB_EXPOSURE_LENGTH,
        description=(
            "Short plain-language summary of web-layer exposure (HTTP endpoints, technologies, "
            "TLS/headers, exposed paths), or an empty string when no web URLs or web findings "
            "were observed."
        ),
    ),
]
ChainTitle = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_CHAIN_TITLE_LENGTH,
        description="Short title naming the compounding risk chain.",
    ),
]
ChainWhy = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_CHAIN_WHY_LENGTH,
        description=(
            "Why these findings compound into greater risk together, in one or two sentences."
        ),
    ),
]
SummaryChanges = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_CHANGES_LENGTH,
        description=(
            "What changed since the previous scan (new, fixed, or regressed findings and assets), "
            "or that nothing changed."
        ),
    ),
]
NextActions = Annotated[
    list[Annotated[str, Field(min_length=1, max_length=MAX_NEXT_ACTION_LENGTH)]],
    Field(
        max_length=MAX_NEXT_ACTIONS,
        description="Concrete next steps for the security team, most urgent first.",
    ),
]


class KeyRisk(BaseModel):
    """One top risk citing a finding from the input."""

    model_config = ConfigDict(extra="forbid")

    finding_ref: FindingRef
    why: RiskWhy


class NotableAsset(BaseModel):
    """One host or URL from the input that looks sensitive or worth checking first."""

    model_config = ConfigDict(extra="forbid")

    asset_ref: AssetRef
    reason: NotableReason


class RiskChain(BaseModel):
    """Two to five existing findings that compound into a higher combined exposure risk."""

    model_config = ConfigDict(extra="forbid")

    title: ChainTitle
    finding_refs: list[FindingRef] = Field(
        min_length=MIN_CHAIN_FINDINGS,
        max_length=MAX_CHAIN_FINDINGS,
        description=(
            "Two to five existing finding refs from the input (e.g. F1, F2) that compound together."
        ),
    )
    asset_ref: AssetRef | None = Field(
        description="Asset ref from the input (e.g. A1) where the chain occurs, or null."
    )
    why: ChainWhy


class ExposureSummary(BaseModel):
    """A short exposure summary for the scanned domain and its observed web endpoints."""

    model_config = ConfigDict(extra="forbid")

    headline: SummaryHeadline
    web_exposure: WebExposure
    key_risks: list[KeyRisk] = Field(
        max_length=MAX_KEY_RISKS,
        description=(
            "Up to five top risks, ranked most urgent first, each citing a finding from the input."
        ),
    )
    risk_chains: list[RiskChain] = Field(
        max_length=MAX_RISK_CHAINS,
        description=(
            "Up to five compounding risk chains grouping two to five existing findings from the "
            "input."
        ),
    )
    notable_assets: list[NotableAsset] = Field(
        max_length=MAX_NOTABLE_ASSETS,
        description=(
            "Up to ten hosts or URLs from the input whose names or web posture suggest sensitive, "
            "administrative, pre-production, CI/CD, or outdated CMS/app services (such as admin, "
            "jenkins, vpn, staging, outdated WordPress, or old)."
        ),
    )
    changes: SummaryChanges
    next_actions: NextActions


class StoredKeyRisk(BaseModel):
    """One validated top risk linked to a real finding ID."""

    model_config = ConfigDict(extra="forbid")

    finding_id: UUID
    why: RiskWhy


class StoredNotableAsset(BaseModel):
    """One validated notable asset linked to a real asset ID."""

    model_config = ConfigDict(extra="forbid")

    asset_id: UUID
    reason: NotableReason


class StoredRiskChain(BaseModel):
    """One validated compounding risk chain linked to real finding IDs (and optional asset ID)."""

    model_config = ConfigDict(extra="forbid")

    title: ChainTitle
    finding_ids: list[UUID] = Field(
        min_length=MIN_CHAIN_FINDINGS,
        max_length=MAX_CHAIN_FINDINGS,
    )
    asset_id: UUID | None = None
    why: ChainWhy


class StoredSummary(BaseModel):
    """`Scan.ai_summary`: one validated exposure summary with real IDs and provenance.

    A row that doesn't validate (written by an older version) counts as missing. Defaults on
    ``web_exposure`` and ``risk_chains`` preserve compatibility with stored ``summary/v1`` rows.
    """

    model_config = ConfigDict(extra="forbid")

    headline: SummaryHeadline
    web_exposure: WebExposure = ""
    key_risks: list[StoredKeyRisk] = Field(max_length=MAX_KEY_RISKS)
    risk_chains: list[StoredRiskChain] = Field(default_factory=list, max_length=MAX_RISK_CHAINS)
    notable_assets: list[StoredNotableAsset] = Field(max_length=MAX_NOTABLE_ASSETS)
    changes: SummaryChanges
    next_actions: NextActions
    prompt_version: str = Field(min_length=1, max_length=50)
    provider: ProviderKind
    model: str = Field(min_length=1, max_length=200)  # as long as `LLMUsage.model`
    generated_at: AwareDatetime


RepoSummaryHeadline = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_HEADLINE_LENGTH,
        description="One short sentence summarizing the repository's current security posture.",
    ),
]
RepoOverview = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_REPO_OVERVIEW_LENGTH,
        description=(
            "Short factual description of what the repository is based solely on scanner facts "
            "(languages, ecosystems, frameworks, manifests, size)."
        ),
    ),
]
ExposedSurfaces = Annotated[
    str,
    Field(
        max_length=MAX_EXPOSED_SURFACES_LENGTH,
        description=(
            "Short summary of observed exposed surfaces (web/API frameworks, Dockerfile "
            "entrypoints and exposed ports, CI/CD deploy targets, and linked external assets), "
            "or an empty string when none were observed."
        ),
    ),
]
SecretTarget = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_SECRET_TARGET_LENGTH,
        description=(
            "What credential or secret to rotate and where it sits (no raw secret values)."
        ),
    ),
]
SecretUrgency = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_SECRET_URGENCY_LENGTH,
        description="Why this secret should be rotated in this order.",
    ),
]


class SecretRotationItem(BaseModel):
    """One active secret finding to rotate, citing a secret finding from the input."""

    model_config = ConfigDict(extra="forbid")

    finding_ref: FindingRef
    target: SecretTarget
    urgency: SecretUrgency


class RepoSummary(BaseModel):
    """A short risk summary for one scanned code repository."""

    model_config = ConfigDict(extra="forbid")

    headline: RepoSummaryHeadline
    overview: RepoOverview
    exposed_surfaces: ExposedSurfaces
    top_risks: list[KeyRisk] = Field(
        max_length=MAX_KEY_RISKS,
        description=(
            "Up to five top risks, ranked most urgent first, each citing a finding from the input."
        ),
    )
    secrets_to_rotate: list[SecretRotationItem] = Field(
        max_length=MAX_SECRETS_TO_ROTATE,
        description=(
            "Up to ten secret findings from the input to rotate first, most urgent first, or an "
            "empty list when no active secrets need rotation."
        ),
    )
    changes: SummaryChanges
    next_actions: NextActions


class StoredSecretRotation(BaseModel):
    """One validated secret-rotation item linked to a real finding ID."""

    model_config = ConfigDict(extra="forbid")

    finding_id: UUID
    target: SecretTarget
    urgency: SecretUrgency


class StoredRepoSummary(BaseModel):
    """`Scan.ai_summary` for a repository scan: validated summary with real IDs and provenance."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["repo"] = "repo"
    headline: RepoSummaryHeadline
    overview: RepoOverview
    exposed_surfaces: ExposedSurfaces = ""
    top_risks: list[StoredKeyRisk] = Field(max_length=MAX_KEY_RISKS)
    secrets_to_rotate: list[StoredSecretRotation] = Field(
        default_factory=list, max_length=MAX_SECRETS_TO_ROTATE
    )
    changes: SummaryChanges
    next_actions: NextActions
    prompt_version: str = Field(min_length=1, max_length=50)
    provider: ProviderKind
    model: str = Field(min_length=1, max_length=200)  # as long as `LLMUsage.model`
    generated_at: AwareDatetime


# --- Binary / mobile app risk summary (#110) -------------------------------------------------

BinarySummaryHeadline = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_HEADLINE_LENGTH,
        description="One short sentence summarizing the binary or app's current security posture.",
    ),
]
BinaryOverview = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_BINARY_OVERVIEW_LENGTH,
        description=(
            "Short factual description of what the binary or app is based solely on scanner facts "
            "(platform, format, architectures/ABIs, build and signing posture, frameworks, "
            "libraries, and SDKs)."
        ),
    ),
]
BinaryCapabilityText = Annotated[
    str,
    Field(
        max_length=MAX_BINARY_CAPABILITY_LENGTH,
        description=(
            "Concise summary of this capability from scanner facts, or an empty string if not "
            "observed."
        ),
    ),
]
BinaryPrivacySdks = Annotated[
    str,
    Field(
        max_length=MAX_BINARY_PRIVACY_SDKS_LENGTH,
        description=(
            "Short summary of detected tracker, analytics, advertising, attribution, or crash-"
            "reporting SDKs, or an empty string when none were observed."
        ),
    ),
]
BinaryChanges = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_CHANGES_LENGTH,
        description=(
            "What changed since the previous version of the app (new or removed permissions, "
            "endpoints, components/SDKs, exported components, privacy SDKs, and findings), or "
            "rescan changes when no previous version exists, or that this is the initial build."
        ),
    ),
]


class BinaryCapabilities(BaseModel):
    """Capabilities observed from binary/app scanner facts (empty string if not observed)."""

    model_config = ConfigDict(extra="forbid")

    network: BinaryCapabilityText = ""
    crypto: BinaryCapabilityText = ""
    ipc: BinaryCapabilityText = ""
    permissions: BinaryCapabilityText = ""


class BinarySummary(BaseModel):
    """A short risk summary for one scanned native binary or mobile app."""

    model_config = ConfigDict(extra="forbid")

    headline: BinarySummaryHeadline
    overview: BinaryOverview
    capabilities: BinaryCapabilities
    privacy_sdks: BinaryPrivacySdks
    top_risks: list[KeyRisk] = Field(
        max_length=MAX_KEY_RISKS,
        description=(
            "Up to five top risks, ranked most urgent first, each citing a finding from the input."
        ),
    )
    changes: BinaryChanges
    next_actions: NextActions


class StoredBinarySummary(BaseModel):
    """`Scan.ai_summary` for a binary/app scan: validated summary with real IDs and provenance."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["binary"] = "binary"
    headline: BinarySummaryHeadline
    overview: BinaryOverview
    capabilities: BinaryCapabilities
    privacy_sdks: BinaryPrivacySdks = ""
    top_risks: list[StoredKeyRisk] = Field(max_length=MAX_KEY_RISKS)
    changes: BinaryChanges
    next_actions: NextActions
    prompt_version: str = Field(min_length=1, max_length=50)
    provider: ProviderKind
    model: str = Field(min_length=1, max_length=200)  # as long as `LLMUsage.model`
    generated_at: AwareDatetime


# --- Cross-module risk chains & org-level exposure summary (#111) ----------------------------

OrgSummaryHeadline = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_HEADLINE_LENGTH,
        description=(
            "One short sentence capturing the organization's most important cross-module exposure."
        ),
    ),
]
OrgSummaryBody = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_ORG_SUMMARY_LENGTH,
        description=(
            "Concise paragraph explaining how connected findings relate across modules and where "
            "the highest combined risk concentrates."
        ),
    ),
]
CrossChainWhy = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_CROSS_CHAIN_WHY_LENGTH,
        description=(
            "One or two sentences explaining how these findings compound into greater "
            "risk together."
        ),
    ),
]
ChainRemediation = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_CHAIN_REMEDIATION_LENGTH,
        description="One concrete action that breaks this risk chain fastest.",
    ),
]


class CrossModuleRiskChain(BaseModel):
    """Two to five existing findings across connected assets that compound into higher risk."""

    model_config = ConfigDict(extra="forbid")

    title: ChainTitle
    severity: Severity = Field(description="Overall severity for the combined risk chain.")
    priority: Priority
    finding_refs: list[FindingRef] = Field(
        min_length=MIN_CHAIN_FINDINGS,
        max_length=MAX_CHAIN_FINDINGS,
        description=(
            "Two to five existing finding refs from the same candidate_chains entry "
            "(for example F1, F2)."
        ),
    )
    asset_refs: list[AssetRef] = Field(
        min_length=MIN_CHAIN_ASSETS,
        max_length=MAX_CHAIN_ASSETS,
        description=(
            "Two to eight existing asset refs from the same candidate_chains entry, ordered "
            "along the connected path when possible."
        ),
    )
    why: CrossChainWhy
    remediation: ChainRemediation


class OrgExposureSummary(BaseModel):
    """Organization-level exposure summary and ranked cross-module risk chains."""

    model_config = ConfigDict(extra="forbid")

    headline: OrgSummaryHeadline
    summary: OrgSummaryBody
    risk_chains: list[CrossModuleRiskChain] = Field(
        max_length=MAX_ORG_RISK_CHAINS,
        description=(
            "Up to five compounding risk chains ranked highest impact first, or an empty list "
            "when connected findings do not meaningfully compound."
        ),
    )
    next_actions: NextActions


class StoredCrossModuleRiskChain(BaseModel):
    """One validated cross-module risk chain linked to real finding and asset UUIDs."""

    model_config = ConfigDict(extra="forbid")

    title: ChainTitle
    severity: Severity
    priority: Priority
    finding_ids: list[UUID] = Field(
        min_length=MIN_CHAIN_FINDINGS,
        max_length=MAX_CHAIN_FINDINGS,
    )
    asset_ids: list[UUID] = Field(
        min_length=MIN_CHAIN_ASSETS,
        max_length=MAX_CHAIN_ASSETS,
    )
    modules: list[str]
    why: CrossChainWhy
    remediation: ChainRemediation


class StoredOrgExposureSummary(BaseModel):
    """`org_exposure_summaries.summary`: validated org-level summary with real IDs and digest."""

    model_config = ConfigDict(extra="forbid")

    headline: OrgSummaryHeadline
    summary: OrgSummaryBody
    risk_chains: list[StoredCrossModuleRiskChain] = Field(
        default_factory=list, max_length=MAX_ORG_RISK_CHAINS
    )
    next_actions: NextActions
    graph_digest: str = Field(pattern=_SHA256_HEX)
    prompt_version: str = Field(min_length=1, max_length=50)
    provider: ProviderKind
    model: str = Field(min_length=1, max_length=200)
    generated_at: AwareDatetime

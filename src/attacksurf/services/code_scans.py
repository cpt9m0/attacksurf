"""Repository code-analysis job execution (#212, ADR 0028, ADR 0035)."""

from collections.abc import Mapping
from uuid import UUID

from sqlalchemy.orm import Session

from attacksurf.domain.artifacts import ArtifactKind, ArtifactPolicy, ArtifactStore
from attacksurf.domain.assets import AssetType
from attacksurf.domain.events import EventDispatcher
from attacksurf.domain.rules import RULES, Rule
from attacksurf.domain.scanners import ScannerGate
from attacksurf.scanners.registry import ScannerRegistry
from attacksurf.services.analysis_scans import AnalysisTargetSpec, run_analysis_scan

_CODE_SPEC = AnalysisTargetSpec(
    expected_asset_type=AssetType.REPO,
    expected_artifact_kind=ArtifactKind.REPO,
    default_scanner="code.secrets",
    missing_artifact_message="Repository artifact is missing or invalid.",
    corrupt_artifact_message="Repository artifact failed its integrity check.",
    failure_log_event="code analysis failed",
    delete_log_event="code artifact deletion failed",
)


def run_code_scan(
    session: Session,
    org_id: UUID,
    job_id: UUID,
    *,
    store: ArtifactStore,
    policy: ArtifactPolicy,
    registry: ScannerRegistry,
    gate: ScannerGate,
    events: EventDispatcher,
    retry_allowed: bool,
    catalog: Mapping[str, Rule] = RULES,
) -> None:
    """Stage an uploaded repository archive, run the sandboxed scanner, and persist results."""
    run_analysis_scan(
        session,
        org_id,
        job_id,
        spec=_CODE_SPEC,
        store=store,
        policy=policy,
        registry=registry,
        gate=gate,
        events=events,
        retry_allowed=retry_allowed,
        catalog=catalog,
    )

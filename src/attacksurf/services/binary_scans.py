"""Binary static-analysis job execution (#102, ADR 0028, ADR 0036)."""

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

_BINARY_SPEC = AnalysisTargetSpec(
    expected_asset_type=AssetType.BINARY,
    expected_artifact_kind=ArtifactKind.BINARY,
    default_scanner="binary.native",
    missing_artifact_message="Binary artifact is missing or invalid.",
    corrupt_artifact_message="Binary artifact failed its integrity check.",
    failure_log_event="binary analysis failed",
    delete_log_event="binary artifact deletion failed",
)


def run_binary_scan(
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
    """Stage an uploaded binary, run the sandboxed native scanner, and persist results."""
    run_analysis_scan(
        session,
        org_id,
        job_id,
        spec=_BINARY_SPEC,
        store=store,
        policy=policy,
        registry=registry,
        gate=gate,
        events=events,
        retry_allowed=retry_allowed,
        catalog=catalog,
    )

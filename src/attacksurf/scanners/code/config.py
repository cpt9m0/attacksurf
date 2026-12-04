"""CI/CD, Dockerfile, and IaC misconfiguration scanner (`code.config`, #95)."""

from attacksurf.domain.assets import AssetType
from attacksurf.domain.scanners import (
    AssetRef,
    ScanContext,
    ScannerError,
    ScannerGrant,
    ScanOutput,
)
from attacksurf.scanners.code.config_output import parse_config_output
from attacksurf.scanners.registry import register_scanner

ANALYZER_NAME = "trivy"


@register_scanner
class CodeConfig:
    name = "code.config"
    asset_types = frozenset({AssetType.REPO})
    queue = "analysis"
    requires_verification = False
    timeout_seconds = 240.0
    grant = ScannerGrant(sandbox_analyzers=frozenset({ANALYZER_NAME}))

    def run(self, ctx: ScanContext, asset: AssetRef) -> ScanOutput:
        if ctx.runtime is None:
            raise ScannerError("Code config scanner requires a guarded runtime.")
        if ctx.artifact_id is None:
            raise ScannerError("Code config scan has no artifact to analyze.")
        result = ctx.runtime.sandbox.run(ANALYZER_NAME, ctx.artifact_id)
        return parse_config_output(result, target=asset)

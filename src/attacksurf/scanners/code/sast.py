"""Repository static analysis scanner (`code.sast`, #94, ADR 0016, ADR 0018)."""

from attacksurf.domain.assets import AssetType
from attacksurf.domain.scanners import (
    AssetRef,
    ScanContext,
    ScannerError,
    ScannerGrant,
    ScanOutput,
)
from attacksurf.scanners.code.sast_output import parse_sast_output
from attacksurf.scanners.registry import register_scanner

ANALYZER_NAME = "opengrep"


@register_scanner
class CodeSast:
    name = "code.sast"
    asset_types = frozenset({AssetType.REPO})
    queue = "analysis"
    requires_verification = False
    timeout_seconds = 240.0
    grant = ScannerGrant(sandbox_analyzers=frozenset({ANALYZER_NAME}))

    def run(self, ctx: ScanContext, asset: AssetRef) -> ScanOutput:
        if ctx.runtime is None:
            raise ScannerError("Code SAST scanner requires a guarded runtime.")
        if ctx.artifact_id is None:
            raise ScannerError("Code SAST scan has no artifact to analyze.")
        result = ctx.runtime.sandbox.run(ANALYZER_NAME, ctx.artifact_id)
        return parse_sast_output(result, target=asset)

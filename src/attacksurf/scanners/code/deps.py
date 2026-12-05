"""Repository vulnerable dependency scanner (`code.deps`, #93, ADR 0016, ADR 0018)."""

from attacksurf.domain.assets import AssetType
from attacksurf.domain.scanners import (
    AssetRef,
    ScanContext,
    ScannerError,
    ScannerGrant,
    ScanOutput,
)
from attacksurf.scanners.code.deps_output import parse_deps_output
from attacksurf.scanners.registry import register_scanner

ANALYZER_NAME = "osv-scanner"


@register_scanner
class CodeDeps:
    name = "code.deps"
    asset_types = frozenset({AssetType.REPO})
    queue = "analysis"
    requires_verification = False
    timeout_seconds = 240.0
    grant = ScannerGrant(sandbox_analyzers=frozenset({ANALYZER_NAME}))

    def run(self, ctx: ScanContext, asset: AssetRef) -> ScanOutput:
        if ctx.runtime is None:
            raise ScannerError("Code dependency scanner requires a guarded runtime.")
        if ctx.artifact_id is None:
            raise ScannerError("Code dependency scan has no artifact to analyze.")
        result = ctx.runtime.sandbox.run(ANALYZER_NAME, ctx.artifact_id)
        return parse_deps_output(
            result,
            target=asset,
            vuln_intel=ctx.runtime.vuln_intel,
        )

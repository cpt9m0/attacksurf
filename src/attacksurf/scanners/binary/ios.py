"""iOS IPA bundle metadata, ATS, entitlements, and provisioning scanner (`binary.ios`, #107)."""

from attacksurf.domain.assets import AssetType
from attacksurf.domain.scanners import (
    AssetRef,
    ScanContext,
    ScannerError,
    ScannerGrant,
    ScanOutput,
)
from attacksurf.scanners.binary.ios_output import parse_binary_ios_output
from attacksurf.scanners.registry import register_scanner

ANALYZER_NAME = "binary-ios"


@register_scanner
class BinaryIos:
    """Analyze iOS IPA Info.plist, Mach-O entitlements, FairPlay encryption, and provisioning."""

    name = "binary.ios"
    asset_types = frozenset({AssetType.BINARY})
    queue = "analysis"
    requires_verification = False
    timeout_seconds = 180.0
    grant = ScannerGrant(sandbox_analyzers=frozenset({ANALYZER_NAME}))

    def run(self, ctx: ScanContext, asset: AssetRef) -> ScanOutput:
        if ctx.runtime is None or ctx.artifact_id is None:
            raise ScannerError("iOS binary sandbox runtime or artifact is not configured.")
        result = ctx.runtime.sandbox.run(ANALYZER_NAME, ctx.artifact_id)
        return parse_binary_ios_output(result, target=asset)

"""Android APK manifest, signing, and network security config scanner (`binary.android`, #105)."""

from attacksurf.domain.assets import AssetType
from attacksurf.domain.scanners import (
    AssetRef,
    ScanContext,
    ScannerError,
    ScannerGrant,
    ScanOutput,
)
from attacksurf.scanners.binary.android_output import parse_binary_android_output
from attacksurf.scanners.registry import register_scanner

ANALYZER_NAME = "binary-android"


@register_scanner
class BinaryAndroid:
    """Analyze Android APK manifests, signing schemes, and NSC via androguard in the sandbox."""

    name = "binary.android"
    asset_types = frozenset({AssetType.BINARY})
    queue = "analysis"
    requires_verification = False
    timeout_seconds = 180.0
    grant = ScannerGrant(sandbox_analyzers=frozenset({ANALYZER_NAME}))

    def run(self, ctx: ScanContext, asset: AssetRef) -> ScanOutput:
        if ctx.runtime is None or ctx.artifact_id is None:
            raise ScannerError("Android binary sandbox runtime or artifact is not configured.")
        result = ctx.runtime.sandbox.run(ANALYZER_NAME, ctx.artifact_id)
        return parse_binary_android_output(result, target=asset)

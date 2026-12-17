"""Android APK SDK inventory and vulnerable library scanner (`binary.android.sdks`, #106)."""

from attacksurf.domain.assets import AssetType
from attacksurf.domain.scanners import (
    AssetRef,
    ScanContext,
    ScannerError,
    ScannerGrant,
    ScanOutput,
)
from attacksurf.scanners.binary.android_sdks_output import parse_binary_android_sdks_output
from attacksurf.scanners.registry import register_scanner

ANALYZER_NAME = "binary-android-sdks"


@register_scanner
class BinaryAndroidSdks:
    """Inventory bundled Android SDKs/trackers and flag vulnerable Maven libraries via OSV."""

    name = "binary.android.sdks"
    asset_types = frozenset({AssetType.BINARY})
    queue = "analysis"
    requires_verification = False
    timeout_seconds = 240.0
    grant = ScannerGrant(sandbox_analyzers=frozenset({ANALYZER_NAME}))

    def run(self, ctx: ScanContext, asset: AssetRef) -> ScanOutput:
        if ctx.runtime is None or ctx.artifact_id is None:
            raise ScannerError("Android SDK sandbox runtime or artifact is not configured.")
        result = ctx.runtime.sandbox.run(ANALYZER_NAME, ctx.artifact_id)
        return parse_binary_android_sdks_output(
            result,
            target=asset,
            vuln_intel=ctx.runtime.vuln_intel,
        )

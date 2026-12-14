"""Binary embedded credential and static endpoint scanner (`binary.secrets`, #103)."""

from attacksurf.domain.assets import AssetType
from attacksurf.domain.scanners import (
    AssetRef,
    ScanContext,
    ScannerError,
    ScannerGrant,
    ScanOutput,
)
from attacksurf.scanners.binary.secrets_output import parse_binary_secrets_output
from attacksurf.scanners.registry import register_scanner

ANALYZER_NAME = "binary-secrets"


@register_scanner
class BinarySecrets:
    name = "binary.secrets"
    asset_types = frozenset({AssetType.BINARY})
    queue = "analysis"
    requires_verification = False
    timeout_seconds = 240.0
    grant = ScannerGrant(sandbox_analyzers=frozenset({ANALYZER_NAME}))

    def run(self, ctx: ScanContext, asset: AssetRef) -> ScanOutput:
        if ctx.runtime is None:
            raise ScannerError("Binary secret scanner requires a guarded runtime.")
        if ctx.artifact_id is None:
            raise ScannerError("Binary secret scan has no artifact to analyze.")
        if ctx.runtime.secret_hasher is None:
            raise ScannerError("Secret hashing is not configured.")
        result = ctx.runtime.sandbox.run(ANALYZER_NAME, ctx.artifact_id)
        return parse_binary_secrets_output(
            result,
            org_id=ctx.org_id,
            target=asset,
            secret_hasher=ctx.runtime.secret_hasher,
        )

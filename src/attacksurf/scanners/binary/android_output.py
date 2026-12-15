"""Strict contract parser and rule evaluator for `binary-android` analyzer output (#105)."""

import ipaddress
import json
from collections.abc import Mapping
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError, model_validator

from attacksurf.domain.findings import Confidence, EvidenceKind, Severity
from attacksurf.domain.references import MAX_STATIC_REFERENCES, StaticReference
from attacksurf.domain.rules.binary import (
    ANDROID_ALLOW_BACKUP,
    ANDROID_CLEARTEXT_TRAFFIC,
    ANDROID_DANGEROUS_PERMISSIONS,
    ANDROID_DEBUG_CERTIFICATE,
    ANDROID_DEBUGGABLE,
    ANDROID_EXPORTED_COMPONENT,
    ANDROID_OLD_MIN_SDK,
    ANDROID_USER_CAS_TRUSTED,
    ANDROID_V1_SIGNATURE_ONLY,
)
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scanners import (
    MAX_ASSET_DETAILS_BYTES,
    MAX_EVIDENCE_BYTES,
    AssetObservation,
    AssetRef,
    RawEvidence,
    RawFinding,
    ScannerError,
    ScanOutput,
)

MAX_ANALYZER_STDOUT_BYTES = 1024 * 1024
MIN_RECOMMENDED_SDK = 24
_CLEARTEXT_DEFAULT_MIN_TARGET_SDK = 28
MAX_EXPORTED_COMPONENT_FINDINGS = 50
_EXIT_REJECTED = 3
_EXIT_ERROR = 4
_REJECTED_REASONS = frozenset(
    {
        "unsupported_format",
        "corrupt_binary",
        "input_too_large",
        "ratio_cap",
        "output_too_large",
    }
)
_ERROR_REASONS = frozenset({"io_error", "parse_error"})
_EXCLUDED_DEEPLINK_HOSTS = frozenset(
    {"schemas.android.com", "example.com", "example.org", "example.net"}
)
_EXCLUDED_DEEPLINK_TLDS = (".invalid",)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class NetworkSecurityConfigPayload(_StrictModel):
    config_path: str | None = Field(default=None, max_length=256)
    parsed: bool
    base_cleartext_permitted: bool | None = None
    base_trusts_user_cas: bool = False
    cleartext_domains: tuple[str, ...] = Field(default=(), max_length=50)
    user_ca_domains: tuple[str, ...] = Field(default=(), max_length=50)
    debug_overrides_user_cas: bool = False


class ExportedComponentPayload(_StrictModel):
    kind: Literal["activity", "activity-alias", "service", "receiver", "provider"]
    name: str = Field(min_length=1, max_length=256)
    permission: str | None = Field(default=None, max_length=256)
    read_permission: str | None = Field(default=None, max_length=256)
    write_permission: str | None = Field(default=None, max_length=256)
    protected: bool
    is_launcher: bool = False
    explicit_exported: bool | None = None


class DeepLinkPayload(_StrictModel):
    component: str = Field(min_length=1, max_length=256)
    scheme: str | None = Field(default=None, max_length=64)
    host: str = Field(min_length=1, max_length=256)
    port: int | None = Field(default=None, ge=1, le=65535)
    auto_verify: bool = False


class SigningCertificatePayload(_StrictModel):
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    subject: str = Field(max_length=512)
    issuer: str = Field(max_length=512)
    not_before: str | None = Field(default=None, max_length=64)
    not_after: str | None = Field(default=None, max_length=64)
    self_signed: bool = False
    is_debug: bool = False


class SigningPayload(_StrictModel):
    signed: bool
    schemes: tuple[Literal["v1", "v2", "v3", "v3.1"], ...] = Field(default=(), max_length=4)
    certificates: tuple[SigningCertificatePayload, ...] = Field(default=(), max_length=16)


class AndroidPayload(_StrictModel):
    package: str | None = Field(default=None, max_length=256)
    version_code: str | None = Field(default=None, max_length=64)
    version_name: str | None = Field(default=None, max_length=128)
    min_sdk: int | None = Field(default=None, ge=1, le=1000)
    target_sdk: int | None = Field(default=None, ge=1, le=1000)
    effective_target_sdk: int = Field(ge=1, le=1000)
    permissions: tuple[str, ...] = Field(default=(), max_length=200)
    permissions_truncated: bool = False
    dangerous_permissions: tuple[str, ...] = Field(default=(), max_length=200)
    debuggable: bool = False
    allow_backup: bool | None = None
    data_extraction_rules: bool = False
    uses_cleartext_traffic: bool | None = None
    network_security_config_ref: str | None = Field(default=None, max_length=256)
    network_security_config: NetworkSecurityConfigPayload | None = None
    exported_components: tuple[ExportedComponentPayload, ...] = Field(default=(), max_length=100)
    exported_components_truncated: bool = False
    deep_links: tuple[DeepLinkPayload, ...] = Field(default=(), max_length=100)
    deep_links_truncated: bool = False
    signing: SigningPayload


class BinaryAndroidOkPayload(_StrictModel):
    version: Literal[1]
    status: Literal["ok"]
    format: Literal["elf", "pe", "macho", "macho_fat", "apk", "ipa"]
    android: AndroidPayload | None = None

    @model_validator(mode="after")
    def validate_format_android(self) -> Self:
        if self.format == "apk" and self.android is None:
            raise ValueError("apk output requires android metadata")
        if self.format != "apk" and self.android is not None:
            raise ValueError("non-apk output must have null android metadata")
        return self


class BinaryAndroidFailurePayload(_StrictModel):
    version: Literal[1]
    status: Literal["rejected", "error"]
    reason: str = Field(min_length=1, max_length=64)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _parse_contract(result: SandboxResult) -> BinaryAndroidOkPayload:
    if result.timed_out:
        raise ScannerError("Android binary analysis timed out.")
    if result.output_exceeded or len(result.stdout) > MAX_ANALYZER_STDOUT_BYTES:
        raise ScannerError("Android analyzer output exceeded the size limit.")
    try:
        parsed = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ScannerError("Android analyzer returned an invalid result.") from None
    if not isinstance(parsed, Mapping):
        raise ScannerError("Android analyzer returned an invalid result.")

    status = parsed.get("status")
    if status == "ok" and result.exit_code == 0:
        try:
            return BinaryAndroidOkPayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Android analyzer returned an invalid result.") from None
    if status == "rejected" and result.exit_code == _EXIT_REJECTED:
        try:
            failure = BinaryAndroidFailurePayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Android analyzer returned an invalid result.") from None
        if failure.reason in _REJECTED_REASONS:
            raise ScannerError(f"Binary rejected by Android analyzer ({failure.reason}).")
    if status == "error" and result.exit_code == _EXIT_ERROR:
        try:
            failure = BinaryAndroidFailurePayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Android analyzer returned an invalid result.") from None
        if failure.reason in _ERROR_REASONS:
            raise ScannerError(f"Android binary analysis failed ({failure.reason}).")
    raise ScannerError("Android analyzer returned an invalid result.")


def _is_loopback_domain(domain: str) -> bool:
    norm = domain.strip().lower().removeprefix("*.")
    if norm in {"localhost", "10.0.2.2"} or norm.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(norm).is_loopback
    except ValueError:
        return False


def _encoded_size(payload: Mapping[str, JsonValue]) -> int:
    return len(json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8"))


def _evaluate_cleartext(android: AndroidPayload, *, target_value: str) -> RawFinding | None:
    nsc = android.network_security_config
    non_loopback_domains: list[str] = []
    reason: str | None = None
    if nsc is not None and nsc.parsed:
        non_loopback_domains = [
            dom for dom in nsc.cleartext_domains if not _is_loopback_domain(dom)
        ]
        if nsc.base_cleartext_permitted is True:
            reason = "nsc_base_config"
        elif non_loopback_domains:
            reason = "nsc_domain_config"
        elif (
            nsc.base_cleartext_permitted is None
            and android.effective_target_sdk < _CLEARTEXT_DEFAULT_MIN_TARGET_SDK
        ):
            reason = "nsc_implicit_target_sdk_under_28"
    elif android.uses_cleartext_traffic is True:
        reason = "manifest_uses_cleartext_traffic"
    elif (
        android.uses_cleartext_traffic is None
        and android.effective_target_sdk < _CLEARTEXT_DEFAULT_MIN_TARGET_SDK
    ):
        reason = "implicit_target_sdk_under_28"

    if reason is None:
        return None
    evidence: dict[str, JsonValue] = {
        "source": reason,
        "uses_cleartext_traffic": android.uses_cleartext_traffic,
        "effective_target_sdk": android.effective_target_sdk,
    }
    if nsc is not None and nsc.parsed:
        evidence["config_path"] = nsc.config_path
        evidence["base_cleartext_permitted"] = nsc.base_cleartext_permitted
        if non_loopback_domains:
            evidence["cleartext_domains"] = list(non_loopback_domains[:20])
    return RawFinding(
        rule_id=ANDROID_CLEARTEXT_TRAFFIC.id,
        confidence=Confidence.HIGH,
        remediation_context={"target": target_value},
        evidence=(RawEvidence(kind=EvidenceKind.RAW, data=evidence),),
    )


def _evaluate_user_cas(android: AndroidPayload, *, target_value: str) -> RawFinding | None:
    nsc = android.network_security_config
    if nsc is None or not nsc.parsed:
        return None
    debug_active = android.debuggable and nsc.debug_overrides_user_cas
    if not (nsc.base_trusts_user_cas or nsc.user_ca_domains or debug_active):
        return None
    data: dict[str, JsonValue] = {
        "config_path": nsc.config_path,
        "base_trusts_user_cas": nsc.base_trusts_user_cas,
        "user_ca_domains": list(nsc.user_ca_domains[:20]),
        "debug_overrides_user_cas": debug_active,
    }
    return RawFinding(
        rule_id=ANDROID_USER_CAS_TRUSTED.id,
        confidence=Confidence.HIGH,
        remediation_context={"target": target_value},
        evidence=(RawEvidence(kind=EvidenceKind.RAW, data=data),),
    )


def _evaluate_dangerous_permissions(
    android: AndroidPayload, *, target_value: str
) -> RawFinding | None:
    if not android.dangerous_permissions:
        return None
    kept: list[str] = []
    truncated = False
    for perm in android.dangerous_permissions:
        candidate = [*kept, perm]
        if (
            _encoded_size(
                {"permissions": list(candidate), "count": len(candidate), "truncated": True}
            )
            > MAX_EVIDENCE_BYTES
        ):
            truncated = True
            break
        kept.append(perm)
    return RawFinding(
        rule_id=ANDROID_DANGEROUS_PERMISSIONS.id,
        confidence=Confidence.HIGH,
        remediation_context={"target": target_value},
        evidence=(
            RawEvidence(
                kind=EvidenceKind.RAW,
                data={
                    "permissions": list(kept),
                    "count": len(android.dangerous_permissions),
                    "truncated": truncated,
                },
            ),
        ),
    )


def _extract_deep_link_references(android: AndroidPayload) -> tuple[StaticReference, ...] | None:
    refs: dict[tuple[str, str | None, int | None], StaticReference] = {}
    for link in android.deep_links:
        host = link.host.strip().lower().removeprefix("*.")
        if (
            not host
            or host in _EXCLUDED_DEEPLINK_HOSTS
            or any(host.endswith(suffix) for suffix in _EXCLUDED_DEEPLINK_TLDS)
        ):
            continue
        is_web_scheme = link.scheme in {"http", "https"}
        scheme: Literal["http", "https"] | None = (
            link.scheme if link.scheme in {"http", "https"} else None  # type: ignore[assignment]
        )
        if not is_web_scheme and "." not in host:
            continue
        port = link.port if is_web_scheme else None
        try:
            ref = StaticReference(host=host, scheme=scheme, port=port, in_config=True)
        except ValidationError:
            continue
        refs.setdefault((ref.host, ref.scheme, ref.port), ref)
        if len(refs) >= MAX_STATIC_REFERENCES:
            break
    if not refs:
        return None
    return tuple(refs.values())


def _trim_list_field(
    container: dict[str, JsonValue],
    key: str,
    observation: Mapping[str, JsonValue],
    *,
    trunc_key: str | None = None,
) -> None:
    while (
        isinstance(items := container.get(key), list)
        and items
        and _encoded_size(observation) > MAX_ASSET_DETAILS_BYTES
    ):
        container[key] = items[: len(items) // 2]
        if trunc_key is not None:
            container[trunc_key] = True


def _build_android_details(android: AndroidPayload) -> dict[str, JsonValue]:
    details: dict[str, JsonValue] = android.model_dump(mode="json")
    observation: dict[str, JsonValue] = {"android": details}
    if _encoded_size(observation) <= MAX_ASSET_DETAILS_BYTES:
        return observation

    for key, trunc_key in (
        ("permissions", "permissions_truncated"),
        ("exported_components", "exported_components_truncated"),
        ("deep_links", "deep_links_truncated"),
        ("dangerous_permissions", None),
    ):
        _trim_list_field(details, key, observation, trunc_key=trunc_key)

    if isinstance(nsc := details.get("network_security_config"), dict):
        _trim_list_field(nsc, "cleartext_domains", observation)
        _trim_list_field(nsc, "user_ca_domains", observation)

    if isinstance(signing := details.get("signing"), dict):
        _trim_list_field(signing, "certificates", observation)

    if _encoded_size(observation) <= MAX_ASSET_DETAILS_BYTES:
        return observation

    return {
        "android": {
            "package": android.package,
            "version_code": android.version_code,
            "version_name": android.version_name,
            "min_sdk": android.min_sdk,
            "target_sdk": android.target_sdk,
            "effective_target_sdk": android.effective_target_sdk,
            "debuggable": android.debuggable,
            "details_truncated": True,
        }
    }


def parse_binary_android_output(result: SandboxResult, *, target: AssetRef) -> ScanOutput:
    """Validate `binary-android` sandbox output and emit findings, metadata, and deep-link refs."""
    ok = _parse_contract(result)
    android = ok.android
    if android is None:
        return ScanOutput()

    findings: list[RawFinding] = []
    if android.debuggable:
        findings.append(
            RawFinding(
                rule_id=ANDROID_DEBUGGABLE.id,
                confidence=Confidence.HIGH,
                remediation_context={"target": target.value},
                evidence=(RawEvidence(kind=EvidenceKind.RAW, data={"debuggable": True}),),
            )
        )

    if android.allow_backup is True or (
        android.allow_backup is None and not android.data_extraction_rules
    ):
        findings.append(
            RawFinding(
                rule_id=ANDROID_ALLOW_BACKUP.id,
                confidence=Confidence.HIGH,
                remediation_context={"target": target.value},
                evidence=(
                    RawEvidence(
                        kind=EvidenceKind.RAW,
                        data={
                            "allow_backup": android.allow_backup,
                            "data_extraction_rules": android.data_extraction_rules,
                            "implicit_default": android.allow_backup is None,
                        },
                    ),
                ),
            )
        )

    if cleartext := _evaluate_cleartext(android, target_value=target.value):
        findings.append(cleartext)

    if user_cas := _evaluate_user_cas(android, target_value=target.value):
        findings.append(user_cas)

    unprotected = [
        comp for comp in android.exported_components if not comp.protected and not comp.is_launcher
    ]
    for comp in unprotected[:MAX_EXPORTED_COMPONENT_FINDINGS]:
        findings.append(
            RawFinding(
                rule_id=ANDROID_EXPORTED_COMPONENT.id,
                location=f"{comp.kind}:{comp.name}",
                confidence=Confidence.HIGH,
                severity=Severity.HIGH if comp.kind == "provider" else None,
                remediation_context={
                    "target": target.value,
                    "component_kind": comp.kind,
                    "component_name": comp.name,
                },
                evidence=(
                    RawEvidence(
                        kind=EvidenceKind.RAW,
                        data={
                            "kind": comp.kind,
                            "name": comp.name,
                            "explicit_exported": comp.explicit_exported,
                            "permission": comp.permission,
                            "read_permission": comp.read_permission,
                            "write_permission": comp.write_permission,
                        },
                    ),
                ),
            )
        )

    effective_min_sdk = android.min_sdk if android.min_sdk is not None else 1
    if effective_min_sdk < MIN_RECOMMENDED_SDK:
        findings.append(
            RawFinding(
                rule_id=ANDROID_OLD_MIN_SDK.id,
                confidence=Confidence.HIGH,
                remediation_context={"target": target.value, "min_sdk": str(effective_min_sdk)},
                evidence=(
                    RawEvidence(
                        kind=EvidenceKind.RAW,
                        data={
                            "min_sdk": android.min_sdk,
                            "effective_min_sdk": effective_min_sdk,
                            "recommended_min_sdk": MIN_RECOMMENDED_SDK,
                        },
                    ),
                ),
            )
        )

    schemes = set(android.signing.schemes)
    if "v1" in schemes and not ({"v2", "v3", "v3.1"} & schemes):
        findings.append(
            RawFinding(
                rule_id=ANDROID_V1_SIGNATURE_ONLY.id,
                confidence=Confidence.HIGH,
                remediation_context={"target": target.value},
                evidence=(
                    RawEvidence(
                        kind=EvidenceKind.RAW,
                        data={"schemes": list(android.signing.schemes)},
                    ),
                ),
            )
        )

    debug_certs = [cert for cert in android.signing.certificates if cert.is_debug]
    if debug_certs:
        cert_evidence: list[JsonValue] = [
            {
                "sha256": cert.sha256,
                "subject": cert.subject,
                "issuer": cert.issuer,
                "not_after": cert.not_after,
            }
            for cert in debug_certs
        ]
        findings.append(
            RawFinding(
                rule_id=ANDROID_DEBUG_CERTIFICATE.id,
                confidence=Confidence.HIGH,
                remediation_context={"target": target.value},
                evidence=(
                    RawEvidence(kind=EvidenceKind.RAW, data={"certificates": cert_evidence}),
                ),
            )
        )

    if dangerous := _evaluate_dangerous_permissions(android, target_value=target.value):
        findings.append(dangerous)

    observation = AssetObservation(asset=target, details=_build_android_details(android))
    return ScanOutput(
        findings=tuple(findings),
        observations=(observation,),
        static_references=_extract_deep_link_references(android),
    )

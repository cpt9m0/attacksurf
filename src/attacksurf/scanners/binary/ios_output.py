"""Strict contract parser and rule evaluator for `binary-ios` analyzer output (#107)."""

import ipaddress
import json
from collections.abc import Mapping
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError, model_validator

from attacksurf.domain.findings import Confidence, EvidenceKind
from attacksurf.domain.references import MAX_STATIC_REFERENCES, StaticReference
from attacksurf.domain.rules.binary import (
    IOS_ATS_DISABLED,
    IOS_ATS_EXCEPTIONS,
    IOS_ENCRYPTED_BINARY,
    IOS_GET_TASK_ALLOW,
    IOS_URL_SCHEMES,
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
_EXIT_REJECTED = 3
_EXIT_ERROR = 4
_REJECTED_REASONS = frozenset(
    {
        "unsupported_format",
        "corrupt_binary",
        "too_many_slices",
        "output_too_large",
        "input_too_large",
        "ratio_cap",
    }
)
_ERROR_REASONS = frozenset({"io_error", "parse_error"})
_WEAK_TLS_VERSIONS = frozenset({"TLSv1.0", "TLSv1.1"})
_IOS_ATS_OVERRIDE_MIN_MAJOR = 10
_EXCLUDED_ASSOC_HOSTS = frozenset({"example.com", "example.org", "example.net"})
_EXCLUDED_ASSOC_TLDS = (".invalid",)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AtsExceptionDomainPayload(_StrictModel):
    domain: str = Field(min_length=1, max_length=256)
    includes_subdomains: bool = False
    allows_insecure_http: bool = False
    minimum_tls_version: str | None = Field(default=None, max_length=32)
    requires_forward_secrecy: bool = True


class AtsPayload(_StrictModel):
    present: bool = False
    allows_arbitrary_loads: bool = False
    allows_arbitrary_loads_in_web_content: bool = False
    allows_arbitrary_loads_for_media: bool = False
    allows_local_networking: bool = False
    has_fine_grained_override: bool = False
    exception_domains: tuple[AtsExceptionDomainPayload, ...] = Field(default=(), max_length=50)
    exception_domains_truncated: bool = False


class UrlTypePayload(_StrictModel):
    name: str | None = Field(default=None, max_length=256)
    role: str | None = Field(default=None, max_length=64)
    schemes: tuple[str, ...] = Field(default=(), max_length=100)


class IosEntitlementsPayload(_StrictModel):
    present: bool = False
    get_task_allow: bool = False
    explicit_get_task_allow: bool | None = None
    aps_environment: str | None = Field(default=None, max_length=64)
    application_identifier: str | None = Field(default=None, max_length=256)
    team_identifier: str | None = Field(default=None, max_length=64)
    associated_domains: tuple[str, ...] = Field(default=(), max_length=100)
    keychain_access_groups: tuple[str, ...] = Field(default=(), max_length=50)
    application_groups: tuple[str, ...] = Field(default=(), max_length=50)
    keys: tuple[str, ...] = Field(default=(), max_length=100)


class DeveloperCertificatePayload(_StrictModel):
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    subject: str = Field(max_length=512)
    issuer: str = Field(max_length=512)
    not_before: str | None = Field(default=None, max_length=64)
    not_after: str | None = Field(default=None, max_length=64)


class MobileProvisionPayload(_StrictModel):
    name: str | None = Field(default=None, max_length=256)
    app_id_name: str | None = Field(default=None, max_length=256)
    team_name: str | None = Field(default=None, max_length=256)
    team_identifiers: tuple[str, ...] = Field(default=(), max_length=16)
    uuid: str | None = Field(default=None, max_length=64)
    profile_type: Literal["enterprise", "development", "ad_hoc", "app_store"]
    creation_date: str | None = Field(default=None, max_length=64)
    expiration_date: str | None = Field(default=None, max_length=64)
    provisions_all_devices: bool = False
    provisioned_devices_count: int = Field(default=0, ge=0)
    get_task_allow: bool = False
    associated_domains: tuple[str, ...] = Field(default=(), max_length=100)
    entitlement_keys: tuple[str, ...] = Field(default=(), max_length=100)
    developer_certificates: tuple[DeveloperCertificatePayload, ...] = Field(
        default=(), max_length=16
    )


class AssociatedDomainPayload(_StrictModel):
    raw: str = Field(min_length=1, max_length=256)
    service: str = Field(min_length=1, max_length=64)
    host: str = Field(min_length=1, max_length=253)
    port: int | None = Field(default=None, ge=1, le=65535)
    wildcard: bool = False
    mode: str | None = Field(default=None, max_length=32)


class EncryptedBinaryPayload(_StrictModel):
    path: str = Field(min_length=1, max_length=256)
    arch: str = Field(min_length=1, max_length=64)
    crypt_id: int = Field(ge=1, le=255)


class EncryptionPayload(_StrictModel):
    any_encrypted: bool = False
    encrypted_binaries: tuple[EncryptedBinaryPayload, ...] = Field(default=(), max_length=64)


class FrameworkPayload(_StrictModel):
    name: str = Field(min_length=1, max_length=128)
    bundle_id: str | None = Field(default=None, max_length=256)
    short_version: str | None = Field(default=None, max_length=64)
    version: str | None = Field(default=None, max_length=64)
    path: str = Field(min_length=1, max_length=256)
    signed: bool = False
    encrypted: bool = False


class IosPayload(_StrictModel):
    app_bundle: str = Field(min_length=1, max_length=256)
    bundle_id: str | None = Field(default=None, max_length=256)
    bundle_name: str | None = Field(default=None, max_length=256)
    display_name: str | None = Field(default=None, max_length=256)
    executable: str | None = Field(default=None, max_length=256)
    version: str | None = Field(default=None, max_length=64)
    short_version: str | None = Field(default=None, max_length=64)
    min_os_version: str | None = Field(default=None, max_length=64)
    platform_name: str | None = Field(default=None, max_length=64)
    sdk_name: str | None = Field(default=None, max_length=64)
    device_families: tuple[str, ...] = Field(default=(), max_length=16)
    usage_descriptions: tuple[str, ...] = Field(default=(), max_length=100)
    background_modes: tuple[str, ...] = Field(default=(), max_length=32)
    file_sharing_enabled: bool = False
    ats: AtsPayload
    url_types: tuple[UrlTypePayload, ...] = Field(default=(), max_length=50)
    custom_url_schemes: tuple[str, ...] = Field(default=(), max_length=100)
    url_schemes_truncated: bool = False
    queried_schemes: tuple[str, ...] = Field(default=(), max_length=100)
    entitlements: IosEntitlementsPayload
    mobileprovision: MobileProvisionPayload | None = None
    associated_domains: tuple[AssociatedDomainPayload, ...] = Field(default=(), max_length=100)
    associated_domains_truncated: bool = False
    encryption: EncryptionPayload
    frameworks: tuple[FrameworkPayload, ...] = Field(default=(), max_length=64)


class BinaryIosOkPayload(_StrictModel):
    version: Literal[1]
    status: Literal["ok"]
    format: Literal["elf", "pe", "macho", "macho_fat", "apk", "ipa"]
    ios: IosPayload | None = None

    @model_validator(mode="after")
    def validate_format_ios(self) -> Self:
        if self.format == "ipa" and self.ios is None:
            raise ValueError("ipa output requires ios metadata")
        if self.format != "ipa" and self.ios is not None:
            raise ValueError("non-ipa output must have null ios metadata")
        return self


class BinaryIosFailurePayload(_StrictModel):
    version: Literal[1]
    status: Literal["rejected", "error"]
    reason: str = Field(min_length=1, max_length=64)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _parse_contract(result: SandboxResult) -> BinaryIosOkPayload:
    if result.timed_out:
        raise ScannerError("iOS binary analysis timed out.")
    if result.output_exceeded or len(result.stdout) > MAX_ANALYZER_STDOUT_BYTES:
        raise ScannerError("iOS analyzer output exceeded the size limit.")
    try:
        parsed = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ScannerError("iOS analyzer returned an invalid result.") from None
    if not isinstance(parsed, Mapping):
        raise ScannerError("iOS analyzer returned an invalid result.")

    status = parsed.get("status")
    if status == "ok" and result.exit_code == 0:
        try:
            return BinaryIosOkPayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("iOS analyzer returned an invalid result.") from None
    if status == "rejected" and result.exit_code == _EXIT_REJECTED:
        try:
            failure = BinaryIosFailurePayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("iOS analyzer returned an invalid result.") from None
        if failure.reason in _REJECTED_REASONS:
            raise ScannerError(f"Binary rejected by iOS analyzer ({failure.reason}).")
    if status == "error" and result.exit_code == _EXIT_ERROR:
        try:
            failure = BinaryIosFailurePayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("iOS analyzer returned an invalid result.") from None
        if failure.reason in _ERROR_REASONS:
            raise ScannerError(f"iOS binary analysis failed ({failure.reason}).")
    raise ScannerError("iOS analyzer returned an invalid result.")


def _encoded_size(payload: Mapping[str, JsonValue]) -> int:
    return len(json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8"))


def _is_loopback_domain(domain: str) -> bool:
    norm = domain.strip().lower().removeprefix("*.")
    if norm == "localhost" or norm.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(norm).is_loopback
    except ValueError:
        return False


def _evaluate_ats_exceptions(ios: IosPayload, *, target_value: str) -> RawFinding | None:
    ats = ios.ats
    weak_domains: list[dict[str, JsonValue]] = []
    for entry in ats.exception_domains:
        if _is_loopback_domain(entry.domain):
            continue
        reasons: list[str] = []
        if entry.allows_insecure_http:
            reasons.append("allows_insecure_http")
        if entry.minimum_tls_version in _WEAK_TLS_VERSIONS:
            reasons.append(f"min_tls:{entry.minimum_tls_version}")
        if not entry.requires_forward_secrecy:
            reasons.append("forward_secrecy_disabled")
        if reasons:
            weak_domains.append(
                {
                    "domain": entry.domain,
                    "includes_subdomains": entry.includes_subdomains,
                    "reasons": reasons,  # type: ignore[dict-item]
                }
            )
    if not (
        ats.allows_arbitrary_loads_in_web_content
        or ats.allows_arbitrary_loads_for_media
        or weak_domains
    ):
        return None
    kept_domains: list[JsonValue] = []
    truncated = ats.exception_domains_truncated
    for dom in weak_domains:
        candidate = [*kept_domains, dom]
        probe: dict[str, JsonValue] = {
            "allows_arbitrary_loads_in_web_content": ats.allows_arbitrary_loads_in_web_content,
            "allows_arbitrary_loads_for_media": ats.allows_arbitrary_loads_for_media,
            "exception_domains": candidate,
            "truncated": True,
        }
        if _encoded_size(probe) > MAX_EVIDENCE_BYTES:
            truncated = True
            break
        kept_domains.append(dom)
    return RawFinding(
        rule_id=IOS_ATS_EXCEPTIONS.id,
        confidence=Confidence.HIGH,
        remediation_context={"target": target_value},
        evidence=(
            RawEvidence(
                kind=EvidenceKind.RAW,
                data={
                    "allows_arbitrary_loads_in_web_content": (
                        ats.allows_arbitrary_loads_in_web_content
                    ),
                    "allows_arbitrary_loads_for_media": ats.allows_arbitrary_loads_for_media,
                    "exception_domains": kept_domains,
                    "truncated": truncated,
                },
            ),
        ),
    )


def _evaluate_get_task_allow(ios: IosPayload, *, target_value: str) -> RawFinding | None:
    sources: list[str] = []
    if ios.entitlements.get_task_allow:
        sources.append("macho_entitlements")
    if (
        ios.entitlements.explicit_get_task_allow is not False
        and ios.mobileprovision is not None
        and ios.mobileprovision.get_task_allow
    ):
        sources.append("mobileprovision")
    if not sources:
        return None
    return RawFinding(
        rule_id=IOS_GET_TASK_ALLOW.id,
        confidence=Confidence.HIGH,
        remediation_context={"target": target_value},
        evidence=(
            RawEvidence(
                kind=EvidenceKind.RAW,
                data={
                    "get_task_allow": True,
                    "sources": sources,  # type: ignore[dict-item]
                },
            ),
        ),
    )


def _evaluate_encrypted_binary(ios: IosPayload, *, target_value: str) -> RawFinding | None:
    if not ios.encryption.any_encrypted:
        return None
    kept: list[JsonValue] = []
    truncated = False
    for item in ios.encryption.encrypted_binaries:
        dumped: dict[str, JsonValue] = item.model_dump(mode="json")
        candidate = [*kept, dumped]
        probe: dict[str, JsonValue] = {
            "encrypted_binaries": candidate,
            "count": len(ios.encryption.encrypted_binaries),
            "limited_analysis": True,
            "truncated": True,
        }
        if _encoded_size(probe) > MAX_EVIDENCE_BYTES:
            truncated = True
            break
        kept.append(dumped)
    return RawFinding(
        rule_id=IOS_ENCRYPTED_BINARY.id,
        confidence=Confidence.HIGH,
        remediation_context={"target": target_value},
        evidence=(
            RawEvidence(
                kind=EvidenceKind.RAW,
                data={
                    "encrypted_binaries": kept,
                    "count": len(ios.encryption.encrypted_binaries),
                    "limited_analysis": True,
                    "truncated": truncated,
                },
            ),
        ),
    )


def _evaluate_url_schemes(ios: IosPayload, *, target_value: str) -> RawFinding | None:
    if not ios.custom_url_schemes:
        return None
    kept: list[str] = []
    truncated = ios.url_schemes_truncated
    for scheme in ios.custom_url_schemes:
        candidate = [*kept, scheme]
        probe: dict[str, JsonValue] = {
            "schemes": list(candidate),
            "count": len(ios.custom_url_schemes),
            "truncated": True,
        }
        if _encoded_size(probe) > MAX_EVIDENCE_BYTES:
            truncated = True
            break
        kept.append(scheme)
    return RawFinding(
        rule_id=IOS_URL_SCHEMES.id,
        confidence=Confidence.HIGH,
        remediation_context={"target": target_value},
        evidence=(
            RawEvidence(
                kind=EvidenceKind.RAW,
                data={
                    "schemes": list(kept),
                    "count": len(ios.custom_url_schemes),
                    "truncated": truncated,
                },
            ),
        ),
    )


def _extract_associated_domain_references(ios: IosPayload) -> tuple[StaticReference, ...] | None:
    refs: dict[tuple[str, str | None, int | None], StaticReference] = {}
    for entry in ios.associated_domains:
        host = entry.host.strip().lower().removeprefix("*.")
        if (
            not host
            or host in _EXCLUDED_ASSOC_HOSTS
            or any(host.endswith(suffix) for suffix in _EXCLUDED_ASSOC_TLDS)
            or "." not in host
        ):
            continue
        try:
            ref = StaticReference(host=host, scheme="https", port=entry.port, in_config=True)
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


def _build_ios_details(ios: IosPayload) -> dict[str, JsonValue]:
    details: dict[str, JsonValue] = ios.model_dump(mode="json")
    observation: dict[str, JsonValue] = {"ios": details}
    if _encoded_size(observation) <= MAX_ASSET_DETAILS_BYTES:
        return observation

    for key, trunc_key in (
        ("usage_descriptions", None),
        ("frameworks", None),
        ("associated_domains", "associated_domains_truncated"),
        ("url_types", None),
        ("custom_url_schemes", "url_schemes_truncated"),
        ("queried_schemes", None),
        ("background_modes", None),
    ):
        _trim_list_field(details, key, observation, trunc_key=trunc_key)

    if isinstance(ats := details.get("ats"), dict):
        _trim_list_field(
            ats, "exception_domains", observation, trunc_key="exception_domains_truncated"
        )

    if isinstance(ent := details.get("entitlements"), dict):
        for key in ("keys", "associated_domains", "keychain_access_groups", "application_groups"):
            _trim_list_field(ent, key, observation)

    if isinstance(mp := details.get("mobileprovision"), dict):
        for key in ("developer_certificates", "associated_domains", "entitlement_keys"):
            _trim_list_field(mp, key, observation)

    if isinstance(enc := details.get("encryption"), dict):
        _trim_list_field(enc, "encrypted_binaries", observation)

    if _encoded_size(observation) <= MAX_ASSET_DETAILS_BYTES:
        return observation

    return {
        "ios": {
            "app_bundle": ios.app_bundle,
            "bundle_id": ios.bundle_id,
            "version": ios.version,
            "short_version": ios.short_version,
            "min_os_version": ios.min_os_version,
            "encrypted": ios.encryption.any_encrypted,
            "details_truncated": True,
        }
    }


def _ats_has_ios10_override(ats: AtsPayload) -> bool:
    return (
        ats.has_fine_grained_override
        or ats.allows_local_networking
        or ats.allows_arbitrary_loads_in_web_content
        or ats.allows_arbitrary_loads_for_media
    )


def _supports_pre_ios10(min_os_version: str | None) -> bool:
    if not min_os_version:
        return False
    major = min_os_version.strip().split(".", 1)[0]
    return major.isdigit() and int(major) < _IOS_ATS_OVERRIDE_MIN_MAJOR


def parse_binary_ios_output(result: SandboxResult, *, target: AssetRef) -> ScanOutput:
    """Validate `binary-ios` sandbox output and emit findings, metadata, and domain refs."""
    ok = _parse_contract(result)
    ios = ok.ios
    if ios is None:
        return ScanOutput()

    findings: list[RawFinding] = []
    has_override = _ats_has_ios10_override(ios.ats)
    if ios.ats.allows_arbitrary_loads and (
        not has_override or _supports_pre_ios10(ios.min_os_version)
    ):
        evidence_data: dict[str, JsonValue] = {"allows_arbitrary_loads": True}
        if has_override:
            evidence_data["applies_to_pre_ios10_only"] = True
            evidence_data["min_os_version"] = ios.min_os_version
        findings.append(
            RawFinding(
                rule_id=IOS_ATS_DISABLED.id,
                confidence=Confidence.HIGH,
                remediation_context={"target": target.value},
                evidence=(
                    RawEvidence(
                        kind=EvidenceKind.RAW,
                        data=evidence_data,
                    ),
                ),
            )
        )

    if ats_exc := _evaluate_ats_exceptions(ios, target_value=target.value):
        findings.append(ats_exc)

    if gta := _evaluate_get_task_allow(ios, target_value=target.value):
        findings.append(gta)

    if enc := _evaluate_encrypted_binary(ios, target_value=target.value):
        findings.append(enc)

    if schemes := _evaluate_url_schemes(ios, target_value=target.value):
        findings.append(schemes)

    observation = AssetObservation(asset=target, details=_build_ios_details(ios))
    return ScanOutput(
        findings=tuple(findings),
        observations=(observation,),
        static_references=_extract_associated_domain_references(ios),
    )

"""Strict contract parser and rule evaluator for `binary-android-sdks` analyzer output (#106)."""

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Literal, Self

from pydantic import Field, JsonValue, ValidationError, model_validator

from attacksurf.domain.findings import Confidence, EvidenceKind
from attacksurf.domain.net import VulnIntelLookup
from attacksurf.domain.rules.binary import ANDROID_VULNERABLE_LIBRARY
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
from attacksurf.scanners.osv_matching import (
    MAX_ADVISORIES_PER_PACKAGE,
    MAX_EVIDENCE_ADVISORIES,
    AdvisoryPayload,
    EnrichedAdvisory,
    OsvSnapshotPayload,
    StrictContractModel,
    advisory_set_digest,
    cve_aliases_for,
    enrich_advisory,
    package_location,
    reject_duplicate_keys,
    serialize_advisory,
    severity_for_advisories,
    sort_advisories,
    summarize_advisories,
    validate_snapshot_freshness,
)

MAX_ANALYZER_STDOUT_BYTES = 1024 * 1024
MAX_SDKS = 300
MAX_PACKAGES = 1000
_EXIT_REJECTED = 3
_EXIT_ERROR = 4
_REJECTED_REASONS = frozenset(
    {
        "unsupported_format",
        "corrupt_binary",
        "input_too_large",
        "ratio_cap",
        "unsupported_method",
        "too_many_findings",
        "output_too_large",
    }
)
_ERROR_REASONS = frozenset(
    {"io_error", "tool_failed", "invalid_report", "osv_db_unavailable", "osv_db_stale"}
)

SdkSource = Literal["meta_inf_version", "gradle_metadata", "pom_properties", "dex_package"]


class BuildMetadataPayload(StrictContractModel):
    agp_version: str | None = Field(default=None, max_length=64)
    build_system: str | None = Field(default=None, max_length=64)
    build_system_version: str | None = Field(default=None, max_length=64)
    kotlin_version: str | None = Field(default=None, max_length=64)


class DetectedSdkPayload(StrictContractModel):
    name: str = Field(min_length=1, max_length=256)
    package: str | None = Field(default=None, max_length=256)
    versions: tuple[str, ...] = Field(default=(), max_length=8)
    category: str = Field(min_length=1, max_length=64)
    is_tracker: bool = False
    sources: tuple[SdkSource, ...] = Field(min_length=1, max_length=4)
    evidence_paths: tuple[str, ...] = Field(default=(), max_length=20)


class VulnerableMavenPackagePayload(StrictContractModel):
    ecosystem: Literal["Maven"]
    name: str = Field(min_length=1, max_length=256)
    version: str = Field(min_length=1, max_length=128)
    advisories: tuple[AdvisoryPayload, ...] = Field(
        min_length=1, max_length=MAX_ADVISORIES_PER_PACKAGE
    )


class AndroidSdksPayload(StrictContractModel):
    osv_snapshot: OsvSnapshotPayload
    build_metadata: BuildMetadataPayload
    sdks: tuple[DetectedSdkPayload, ...] = Field(default=(), max_length=MAX_SDKS)
    sdks_truncated: bool = False
    vulnerable_packages: tuple[VulnerableMavenPackagePayload, ...] = Field(
        default=(), max_length=MAX_PACKAGES
    )


class BinaryAndroidSdksOkPayload(StrictContractModel):
    version: Literal[1]
    status: Literal["ok"]
    format: Literal["elf", "pe", "macho", "macho_fat", "apk", "ipa"]
    android_sdks: AndroidSdksPayload | None = None

    @model_validator(mode="after")
    def validate_format_android_sdks(self) -> Self:
        if self.format == "apk" and self.android_sdks is None:
            raise ValueError("apk output requires android_sdks metadata")
        if self.format != "apk" and self.android_sdks is not None:
            raise ValueError("non-apk output must have null android_sdks metadata")
        return self


class BinaryAndroidSdksFailurePayload(StrictContractModel):
    version: Literal[1]
    status: Literal["rejected", "error"]
    reason: str = Field(min_length=1, max_length=64)


def _raise_failure(parsed: Mapping[str, Any], exit_code: int | None) -> None:
    status = parsed.get("status")
    expected_code = (
        _EXIT_REJECTED if status == "rejected" else _EXIT_ERROR if status == "error" else None
    )
    if expected_code is None or exit_code != expected_code:
        raise ScannerError("Android SDK analyzer returned an invalid result.")
    try:
        failure = BinaryAndroidSdksFailurePayload.model_validate(parsed)
    except ValidationError:
        raise ScannerError("Android SDK analyzer returned an invalid result.") from None
    if status == "rejected" and failure.reason in _REJECTED_REASONS:
        raise ScannerError(f"Binary rejected by Android SDK analyzer ({failure.reason}).")
    if status == "error" and failure.reason in _ERROR_REASONS:
        if failure.reason == "osv_db_stale":
            raise ScannerError("OSV vulnerability snapshot is older than 7 days.")
        if failure.reason == "osv_db_unavailable":
            raise ScannerError("OSV vulnerability snapshot is not available.")
        raise ScannerError(f"Android SDK analysis failed ({failure.reason}).")
    raise ScannerError("Android SDK analyzer returned an invalid result.")


def _parse_contract(result: SandboxResult) -> BinaryAndroidSdksOkPayload:
    if result.timed_out:
        raise ScannerError("Android SDK analysis timed out.")
    if result.output_exceeded or len(result.stdout) > MAX_ANALYZER_STDOUT_BYTES:
        raise ScannerError("Android SDK analyzer output exceeded the size limit.")
    try:
        parsed = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ScannerError("Android SDK analyzer returned an invalid result.") from None
    if not isinstance(parsed, Mapping):
        raise ScannerError("Android SDK analyzer returned an invalid result.")

    if parsed.get("status") == "ok" and result.exit_code == 0:
        try:
            return BinaryAndroidSdksOkPayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Android SDK analyzer returned an invalid result.") from None
    _raise_failure(parsed, result.exit_code)
    raise AssertionError("unreachable")  # pragma: no cover


def _bounded_library_evidence(
    *,
    package_name: str,
    version: str,
    sdk: DetectedSdkPayload | None,
    advisories: Sequence[EnrichedAdvisory],
    snapshot: OsvSnapshotPayload,
) -> dict[str, JsonValue]:
    fixed_versions = sorted(dict.fromkeys(v for adv in advisories for v in adv.fixed_versions))[:20]
    serialized: list[JsonValue] = [
        serialize_advisory(a) for a in advisories[:MAX_EVIDENCE_ADVISORIES]
    ]
    max_cvss = max((a.cvss for a in advisories if a.cvss is not None), default=None)
    max_epss = max((a.epss_score for a in advisories if a.epss_score is not None), default=None)
    kev_count = sum(1 for a in advisories if a.in_kev)
    data: dict[str, JsonValue] = {
        "ecosystem": "Maven",
        "package": package_name,
        "version": version,
        "sdk_name": sdk.name if sdk is not None else None,
        "category": sdk.category if sdk is not None else "library",
        "is_tracker": sdk.is_tracker if sdk is not None else False,
        "sources": list(sdk.sources) if sdk is not None else [],
        "evidence_paths": list(sdk.evidence_paths) if sdk is not None else [],
        "fixed_versions": list(fixed_versions),
        "max_cvss": max_cvss,
        "kev_count": kev_count,
        "max_epss": max_epss,
        "total_advisories": len(advisories),
        "advisories_truncated": len(advisories) > len(serialized),
        "vuln_set_sha256": advisory_set_digest(advisories),
        "osv_snapshot": {
            "snapshot_id": snapshot.snapshot_id,
            "synced_at": snapshot.synced_at.astimezone(UTC).isoformat(),
            "sha256": snapshot.sha256,
        },
        "advisories": serialized,
    }
    while (
        serialized
        and len(json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8"))
        > MAX_EVIDENCE_BYTES
    ):
        serialized.pop()
        data["advisories_truncated"] = True
    return data


def _bounded_android_sdks_details(
    payload: AndroidSdksPayload,
    *,
    vulnerable_packages: Mapping[tuple[str, str], Sequence[EnrichedAdvisory]],
) -> dict[str, JsonValue]:
    vulnerable_pkg_names = {name.lower() for name, _ in vulnerable_packages}
    trackers_list: list[JsonValue] = [
        {
            "name": sdk.name,
            "package": sdk.package,
            "category": sdk.category,
            "versions": list(sdk.versions),
            "sources": list(sdk.sources),
        }
        for sdk in payload.sdks
        if sdk.is_tracker
    ]
    sdks_list: list[JsonValue] = [
        {
            "name": sdk.name,
            "package": sdk.package,
            "versions": list(sdk.versions),
            "category": sdk.category,
            "is_tracker": sdk.is_tracker,
            "sources": list(sdk.sources),
            "vulnerable": bool(sdk.package and sdk.package.lower() in vulnerable_pkg_names),
        }
        for sdk in payload.sdks
    ]
    tracker_categories = sorted({sdk.category for sdk in payload.sdks if sdk.is_tracker})
    summary: dict[str, JsonValue] = {
        "total_sdks": len(payload.sdks),
        "versioned_sdks": sum(1 for sdk in payload.sdks if sdk.versions),
        "vulnerable_sdks": len(vulnerable_packages),
        "tracker_count": len(trackers_list),
        "tracker_categories": list(tracker_categories),
    }
    snapshot_meta: dict[str, JsonValue] = {
        "snapshot_id": payload.osv_snapshot.snapshot_id,
        "synced_at": payload.osv_snapshot.synced_at.astimezone(UTC).isoformat(),
        "sha256": payload.osv_snapshot.sha256,
    }
    sdks_truncated = payload.sdks_truncated
    trackers_truncated = False

    while True:
        details: dict[str, JsonValue] = {
            "osv_snapshot": snapshot_meta,
            "build_metadata": payload.build_metadata.model_dump(mode="json"),
            "summary": summary,
            "trackers": trackers_list,
            "trackers_truncated": trackers_truncated,
            "sdks": sdks_list,
            "sdks_truncated": sdks_truncated,
        }
        encoded = json.dumps({"android_sdks": details}, ensure_ascii=False, allow_nan=False).encode(
            "utf-8"
        )
        if len(encoded) <= MAX_ASSET_DETAILS_BYTES:
            return details
        if sdks_list:
            sdks_list = sdks_list[: len(sdks_list) // 2] if len(sdks_list) > 1 else []
            sdks_truncated = True
            continue
        if trackers_list:
            trackers_list = (
                trackers_list[: len(trackers_list) // 2] if len(trackers_list) > 1 else []
            )
            trackers_truncated = True
            continue
        return details


def parse_binary_android_sdks_output(
    result: SandboxResult,
    *,
    target: AssetRef,
    vuln_intel: VulnIntelLookup,
    now: datetime | None = None,
) -> ScanOutput:
    """Validate `binary-android-sdks` output, enrich Maven advisories, and emit SDK details."""
    ok = _parse_contract(result)
    payload = ok.android_sdks
    if payload is None:
        return ScanOutput()

    validate_snapshot_freshness(
        payload.osv_snapshot,
        now=now,
        error_message="Android SDK analyzer returned an invalid result.",
    )

    sdks_by_pkg: dict[str, DetectedSdkPayload] = {
        sdk.package.lower(): sdk for sdk in payload.sdks if sdk.package is not None
    }
    grouped: dict[tuple[str, str], dict[str, AdvisoryPayload]] = {}
    all_cve_ids: set[str] = set()
    for pkg in payload.vulnerable_packages:
        adv_map = grouped.setdefault((pkg.name, pkg.version), {})
        for adv in pkg.advisories:
            adv_map.setdefault(adv.id, adv)
            all_cve_ids.update(cve_aliases_for(adv))

    cve_meta = vuln_intel.lookup_cves(sorted(all_cve_ids)) if all_cve_ids else {}

    enriched_by_pkg: dict[tuple[str, str], list[EnrichedAdvisory]] = {}
    findings: list[RawFinding] = []
    for key in sorted(grouped):
        name, version = key
        enriched = sort_advisories(
            [enrich_advisory(adv, cve_meta) for adv in grouped[key].values()]
        )
        enriched_by_pkg[key] = enriched
        fixed_list = list(dict.fromkeys(v for adv in enriched for v in adv.fixed_versions))
        fixed_display = ", ".join(fixed_list[:3]) if fixed_list else "a patched release"
        evidence_data = _bounded_library_evidence(
            package_name=name,
            version=version,
            sdk=sdks_by_pkg.get(name.lower()),
            advisories=enriched,
            snapshot=payload.osv_snapshot,
        )
        findings.append(
            RawFinding(
                rule_id=ANDROID_VULNERABLE_LIBRARY.id,
                location=package_location("Maven", name, version),
                severity=severity_for_advisories(enriched),
                confidence=Confidence.HIGH,
                remediation_context={
                    "ecosystem": "Maven",
                    "package": name,
                    "version": version,
                    "fixed_version": fixed_display,
                    "target": target.value,
                    "advisory_summary": summarize_advisories(enriched),
                },
                evidence=(RawEvidence(kind=EvidenceKind.RAW, data=evidence_data),),
            )
        )

    observation = AssetObservation(
        asset=target,
        details={
            "android_sdks": _bounded_android_sdks_details(
                payload, vulnerable_packages=enriched_by_pkg
            )
        },
    )
    return ScanOutput(findings=tuple(findings), observations=(observation,))

"""Build bounded binary/app AI summary inputs and version diffs (#110).

Read-only and tenant-scoped building blocks called by `services.summary.run_summary`. Never
reads artifact bytes from storage and never includes certificate identities or provisioning
profile PII.
"""

import ipaddress
from collections import Counter
from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Any
from uuid import UUID

from sqlalchemy import exists, or_, select
from sqlalchemy.orm import Session

from attacksurf.ai.binary_summary import (
    MAX_BINARY_SUMMARY_COMPONENTS,
    MAX_BINARY_SUMMARY_DIFF_ITEMS,
    MAX_BINARY_SUMMARY_DIFF_RULES,
    MAX_BINARY_SUMMARY_ENDPOINTS,
    MAX_BINARY_SUMMARY_FINDINGS,
    MAX_BINARY_SUMMARY_FRAMEWORKS,
    MAX_BINARY_SUMMARY_IPC_SIGNALS,
    MAX_BINARY_SUMMARY_LIBRARIES,
    MAX_BINARY_SUMMARY_PERMISSIONS,
    MAX_BINARY_SUMMARY_PRIVACY_SDKS,
    BinaryCapabilityFacts,
    BinaryComponentFact,
    BinaryFacts,
    BinaryPrivacySdkFact,
    BinarySummaryFinding,
    BinarySummaryFindingTriage,
    BinarySummaryInput,
    BinaryVersionDiff,
)
from attacksurf.ai.schemas import TriagePriority
from attacksurf.ai.summary import (
    MAX_SUMMARY_DIFF_ASSETS,
    SummaryAssetChanges,
    SummaryDiff,
    SummarySeverityCounts,
)
from attacksurf.ai.triage import (
    BinaryComponent,
    BinarySliceSummary,
    extract_binary_hints,
    is_binary_network_library,
)
from attacksurf.domain.artifacts import ArtifactKind
from attacksurf.domain.assets import BINARY_PREFIX, AssetType, RelationKind
from attacksurf.domain.findings import ACTIVE_STATUSES, SEVERITY_RANK
from attacksurf.domain.scans import ScanNotFound, ScanStatus
from attacksurf.infra.db.models import (
    Artifact,
    Asset,
    AssetRelation,
    Evidence,
    Finding,
    FindingObservation,
    Scan,
)
from attacksurf.infra.db.tenancy import get_scoped, scoped
from attacksurf.services import binary_views, scan_views
from attacksurf.services.triage import binary_context_digests, stored_triage, triage_is_stale

_PRIORITY_ORDER = {priority: index for index, priority in enumerate(TriagePriority)}
_SHORT_DIGEST = 12
_CLEARTEXT_DEFAULT_MIN_TARGET_SDK = 28
_IOS_ATS_OVERRIDE_MIN_MAJOR = 10
_BINARY_PLATFORM_BY_FORMAT = {
    "elf": "linux",
    "pe": "windows",
    "macho": "macos",
    "macho_fat": "macos",
    "apk": "android",
    "ipa": "ios",
}
_BINARY_FORMAT_HINT_MAP = {
    "elf": "elf",
    "pe": "pe",
    "macho": "macho",
    "macho_fat": "macho_fat",
    "apk": "apk",
    "ipa": "ipa",
}
_PRIORITY_ANDROID_PERMS = frozenset(
    {
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.ACCESS_WIFI_STATE",
        "android.permission.CHANGE_NETWORK_STATE",
        "android.permission.CHANGE_WIFI_STATE",
    }
)
_CRYPTO_MARKERS = (
    "libcrypto",
    "libssl",
    "libsodium",
    "libgcrypt",
    "mbedtls",
    "wolfssl",
    "gnutls",
    "bcrypt.dll",
    "ncrypt.dll",
    "crypt32.dll",
    "commoncrypto",
    "security.framework",
    "openssl",
    "boringssl",
    "bouncycastle",
    "conscrypt",
    "sqlcipher",
    "tink",
    "cryptokit",
)
_NATIVE_NETWORK_COMPONENT_SLUGS = frozenset(
    {
        "curl",
        "nghttp2",
        "libssh",
        "libssh2",
        "c_ares",
        "dropbear",
        "openssh",
        "openssl",
        "mbedtls",
        "wolfssl",
        "gnutls",
    }
)
_NATIVE_CRYPTO_COMPONENT_SLUGS = frozenset(
    {
        "openssl",
        "mbedtls",
        "wolfssl",
        "gnutls",
    }
)
_IPC_LIB_MARKERS = (
    "libdbus",
    "libxpc",
    "rpcrt4.dll",
    "ole32.dll",
    "combase.dll",
    "libzmq",
    "libgrpc",
    "libbinder",
)
_IOS_NET_FRAMEWORK_MARKERS = (
    "alamofire",
    "afnetworking",
    "starscream",
    "moya",
    "grpc",
    "cfnetwork",
)
_ANDROID_NET_SDK_MARKERS = (
    "okhttp",
    "okio",
    "retrofit",
    "volley",
    "ktor",
    "cronet",
    "grpc",
)
_IOS_PRIVACY_SDK_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("firebaseanalytics", "analytics"),
    ("crashlytics", "crash_reporting"),
    ("appsflyer", "attribution"),
    ("adjust", "attribution"),
    ("fbsdk", "advertising"),
    ("facebook", "advertising"),
    ("googlemobileads", "advertising"),
    ("admob", "advertising"),
    ("mixpanel", "analytics"),
    ("amplitude", "analytics"),
    ("segment", "analytics"),
    ("sentry", "crash_reporting"),
    ("braze", "analytics"),
    ("onesignal", "analytics"),
    ("branch", "attribution"),
    ("flurry", "analytics"),
    ("kochava", "attribution"),
    ("datadog", "analytics"),
    ("bugsnag", "crash_reporting"),
    ("instabug", "crash_reporting"),
    ("clevertap", "analytics"),
    ("moengage", "analytics"),
    ("singular", "attribution"),
    ("unityads", "advertising"),
    ("applovin", "advertising"),
    ("ironsource", "advertising"),
    ("vungle", "advertising"),
    ("chartboost", "advertising"),
)
_COMPONENT_DISPLAY_TO_SLUG: Mapping[str, str] = MappingProxyType(
    {
        "libcurl": "curl",
        "xz utils": "xz",
        "zstandard": "zstd",
        "mbed tls": "mbedtls",
        "dropbear ssh": "dropbear",
        "gnu c library": "glibc",
    }
)
_MAX_VERSION_DIFF_ITEMS_PER_COMP = 5


def _component_slug(name: str) -> str:
    lowered = " ".join(name.strip().lower().split())
    if lowered in _COMPONENT_DISPLAY_TO_SLUG:
        return _COMPONENT_DISPLAY_TO_SLUG[lowered]
    return lowered.replace("-", "_").replace(" ", "_")


def build_binary_summary_input(session: Session, org_id: UUID, scan_id: UUID) -> BinarySummaryInput:
    """Assemble bounded, tenant-scoped scanner facts, version diff, and findings for a binary scan.

    Read-only building block: does not commit. Raises `ScanNotFound` for missing or foreign scans.
    """
    scan = get_scoped(session, Scan, scan_id, org_id)
    if scan is None:
        raise ScanNotFound(str(scan_id))
    root = get_scoped(session, Asset, scan.root_asset_id, org_id)
    if root is None:
        raise ScanNotFound(str(scan_id))

    current_findings = _load_scan_findings(session, org_id, scan_id)
    digest = binary_context_digests(session, org_id, [root.id]).get(root.id)
    selected_findings = _select_binary_findings(current_findings, context_digest=digest)

    latest_size = session.scalar(
        scoped(Artifact, org_id)
        .where(Artifact.asset_id == root.id, Artifact.kind == ArtifactKind.BINARY)
        .order_by(Artifact.created_at.desc(), Artifact.id.desc())
        .with_only_columns(Artifact.size_bytes)
        .limit(1)
    )
    linked_rows = _load_linked_assets(session, org_id, root.id)
    component_evidence = _load_component_evidence(session, org_id, current_findings)
    all_rule_ids = tuple(sorted({finding.rule_id for finding in current_findings}))
    facts = _extract_binary_facts(
        root,
        size_bytes=latest_size,
        linked_rows=linked_rows,
        active_findings=current_findings,
        component_evidence=component_evidence,
        all_rule_ids=all_rule_ids,
    )

    previous = _find_previous_binary_version(session, org_id, root)
    version_diff = (
        _compute_version_diff(
            session,
            org_id,
            previous,
            root,
            current_findings=current_findings,
            current_linked_rows=linked_rows,
        )
        if previous is not None
        else None
    )
    rescan_changes = _to_summary_diff(scan_views.parse_diff(scan.stats))
    return BinarySummaryInput(
        facts=facts,
        version_diff=version_diff,
        rescan_changes=rescan_changes,
        findings=selected_findings,
    )


def _load_scan_findings(session: Session, org_id: UUID, scan_id: UUID) -> list[Finding]:
    return list(
        session.scalars(
            scoped(Finding, org_id)
            .join(
                FindingObservation,
                (FindingObservation.finding_id == Finding.id)
                & (FindingObservation.org_id == Finding.org_id),
            )
            .where(
                FindingObservation.scan_id == scan_id,
                FindingObservation.suppressed.is_(False),
                Finding.status.in_(ACTIVE_STATUSES),
                Finding.suppressed.is_(False),
            )
        ).all()
    )


def _select_binary_findings(
    rows: Sequence[Finding], *, context_digest: str | None
) -> tuple[BinarySummaryFinding, ...]:
    candidates: list[tuple[Finding, str, BinarySummaryFindingTriage | None]] = []
    for finding in rows:
        triage = stored_triage(finding)
        current_triage: BinarySummaryFindingTriage | None = None
        if triage is not None and not triage_is_stale(
            finding, triage, context_digest=context_digest
        ):
            current_triage = BinarySummaryFindingTriage(
                priority=triage.priority,
                adjusted_severity=triage.adjusted_severity,
                false_positive_likelihood=triage.false_positive_likelihood,
                rationale=triage.rationale,
            )
        candidates.append((finding, finding.location or "", current_triage))

    candidates.sort(key=_binary_finding_sort_key)
    selected = candidates[:MAX_BINARY_SUMMARY_FINDINGS]
    return tuple(
        BinarySummaryFinding(
            ref=f"F{index}",
            finding_id=finding.id,
            rule_id=finding.rule_id,
            category=binary_views.binary_finding_category(finding.rule_id).value,
            title=finding.title,
            severity=finding.severity,
            location=location,
            triage=current_triage,
        )
        for index, (finding, location, current_triage) in enumerate(selected, start=1)
    )


def _binary_finding_sort_key(
    item: tuple[Finding, str, BinarySummaryFindingTriage | None],
) -> tuple[int, int, int, int, str, UUID]:
    finding, _, triage = item
    if triage is not None:
        return (
            0,
            _PRIORITY_ORDER[triage.priority],
            -SEVERITY_RANK[triage.adjusted_severity],
            -SEVERITY_RANK[finding.severity],
            finding.title,
            finding.id,
        )
    return (
        1,
        len(_PRIORITY_ORDER),
        -SEVERITY_RANK[finding.severity],
        -SEVERITY_RANK[finding.severity],
        finding.title,
        finding.id,
    )


def _load_linked_assets(
    session: Session, org_id: UUID, asset_id: UUID
) -> list[tuple[AssetType, str]]:
    rows = session.execute(
        scoped(Asset, org_id)
        .join(
            AssetRelation,
            (AssetRelation.to_asset_id == Asset.id) & (AssetRelation.org_id == Asset.org_id),
        )
        .where(
            AssetRelation.from_asset_id == asset_id,
            AssetRelation.kind == RelationKind.REFERENCES,
            Asset.is_active.is_(True),
        )
        .with_only_columns(Asset.type, Asset.value)
        .order_by(Asset.type, Asset.value)
    ).all()
    return [(asset_type, value) for asset_type, value in rows]


def _load_component_evidence(
    session: Session, org_id: UUID, findings: Sequence[Finding]
) -> dict[UUID, Mapping[str, Any]]:
    finding_ids = [f.id for f in findings if f.rule_id == "binary.components.known_vulnerable"]
    if not finding_ids:
        return {}
    rows = session.scalars(
        scoped(Evidence, org_id)
        .where(Evidence.finding_id.in_(finding_ids))
        .order_by(Evidence.captured_at.desc(), Evidence.id.desc())
    ).all()
    latest: dict[UUID, Mapping[str, Any]] = {}
    for row in rows:
        if row.finding_id not in latest and isinstance(row.data, Mapping):
            latest[row.finding_id] = row.data
    return latest


def _extract_evidence_versions(ev: Mapping[str, Any]) -> tuple[str, ...]:
    versions = _str_list(ev.get("versions"))
    if versions:
        return tuple(versions)
    single = _opt_str(ev.get("version"))
    if single:
        parts = tuple(part.strip() for part in single.split(",") if part.strip())
        if parts:
            return parts
    return ()


def _index_vulnerable_components(
    active_findings: Sequence[Finding],
    evidence_by_finding: Mapping[UUID, Mapping[str, Any]],
) -> tuple[set[tuple[str, str]], set[str]]:
    versioned: set[tuple[str, str]] = set()
    unversioned: set[str] = set()
    for finding in active_findings:
        if finding.rule_id != "binary.components.known_vulnerable":
            continue
        keys: set[str] = set()
        if loc := _opt_str(finding.location):
            keys.add(loc.casefold())
            keys.add(_component_slug(loc))
        ev = evidence_by_finding.get(finding.id) or {}
        if product := _opt_str(ev.get("product")):
            keys.add(product.casefold())
            keys.add(_component_slug(product))
        if not keys:
            continue
        versions = _extract_evidence_versions(ev)
        if versions:
            for key in keys:
                for ver in versions:
                    versioned.add((key, ver))
        else:
            unversioned.update(keys)
    return versioned, unversioned


def _extract_binary_facts(
    root: Asset,
    *,
    size_bytes: int | None,
    linked_rows: Sequence[tuple[AssetType, str]],
    active_findings: Sequence[Finding],
    component_evidence: Mapping[UUID, Mapping[str, Any]],
    all_rule_ids: tuple[str, ...],
) -> BinaryFacts:
    details = root.details if isinstance(root.details, Mapping) else {}
    binary_map = _submap(details, "binary")
    upload_map = _submap(details, "upload")
    android_map = details.get("android") if isinstance(details.get("android"), Mapping) else None
    android_sdks_map = _submap(details, "android_sdks")
    ios_map = details.get("ios") if isinstance(details.get("ios"), Mapping) else None

    fmt = _resolve_format(binary_map, upload_map, android_map, ios_map)
    platform = _BINARY_PLATFORM_BY_FORMAT.get(fmt, "unknown")
    filename = _opt_str(upload_map.get("filename")) or ""
    package_id = _package_id(android_map, ios_map)
    short_sha = root.value.removeprefix(BINARY_PREFIX)[:_SHORT_DIGEST]
    display_name = _display_name(ios_map, package_id, filename, short_sha)
    version = _version_label(binary_map, android_map, ios_map)
    arch_summary = _arch_summary(binary_map, fmt)

    slices, all_libs, file_types = _extract_slices_and_libs(binary_map)
    components_raw, components_facts = _extract_components(
        details, active_findings, component_evidence
    )
    hardening_summary = _build_hardening_summary(binary_map, top_format=fmt)
    signing_summary = _build_signing_summary(fmt, binary_map, android_map, ios_map)
    build_metadata = _extract_build_metadata(android_sdks_map)
    frameworks = _extract_frameworks(android_sdks_map, ios_map)
    all_privacy_sdks, tracker_categories = _extract_privacy_sdks(android_sdks_map, ios_map)
    privacy_sdks = all_privacy_sdks[:MAX_BINARY_SUMMARY_PRIVACY_SDKS]

    capabilities = _build_capabilities(
        details=details,
        all_libs=all_libs,
        components_facts=components_facts,
        android_map=android_map,
        android_sdks_map=android_sdks_map,
        ios_map=ios_map,
        linked_rows=linked_rows,
    )
    app_hints, build_hints = extract_binary_hints(
        fmt=fmt,
        slices=slices,
        libraries=all_libs,
        components=components_raw,
        permissions=(*capabilities.dangerous_permissions, *capabilities.other_permissions),
        dangerous_permissions=capabilities.dangerous_permissions,
        sdks=tuple(sdk.name for sdk in privacy_sdks) or frameworks,
        signing_summary=signing_summary,
        mobile_flags=capabilities.mobile_posture,
        filename=filename,
        rule_ids=all_rule_ids,
    )

    return BinaryFacts(
        format=fmt,
        platform=platform,
        display_name=display_name,
        filename=filename,
        package_id=package_id,
        version=version,
        arch_summary=arch_summary,
        size_bytes=size_bytes,
        short_sha256=short_sha,
        file_types=file_types,
        app_hints=app_hints,
        build_hints=build_hints,
        signing_summary=MappingProxyType(signing_summary),
        hardening_summary=MappingProxyType(hardening_summary),
        build_metadata=MappingProxyType(build_metadata),
        frameworks=frameworks,
        components=components_facts,
        privacy_sdks=privacy_sdks,
        tracker_categories=tracker_categories,
        capabilities=capabilities,
    )


def _extract_slices_and_libs(
    binary_map: Mapping[str, Any],
) -> tuple[tuple[BinarySliceSummary, ...], tuple[str, ...], tuple[str, ...]]:
    raw_slices = binary_map.get("slices")
    if not isinstance(raw_slices, list):
        return (), (), ()
    slices: list[BinarySliceSummary] = []
    libs: list[str] = []
    seen_libs: set[str] = set()
    file_types: list[str] = []
    for sl in raw_slices:
        if not isinstance(sl, Mapping):
            continue
        ftype = _opt_str(sl.get("file_type")) or ""
        if ftype and ftype not in file_types:
            file_types.append(ftype)
        slices.append(
            BinarySliceSummary(
                format=_opt_str(sl.get("format")) or "",
                arch=_opt_str(sl.get("arch")) or "",
                bitness=_opt_int(sl.get("bitness")) or 0,
                file_type=ftype,
                abi=_opt_str(sl.get("abi")),
                path=_opt_str(sl.get("path")),
                stripped=sl.get("stripped") is True,
                signed=sl.get("signed") is True,
            )
        )
        for lib in _str_list(sl.get("libraries")):
            if lib not in seen_libs:
                seen_libs.add(lib)
                libs.append(lib)
    return tuple(slices), tuple(libs), tuple(file_types)


def _extract_components(
    details: Mapping[str, Any],
    active_findings: Sequence[Finding],
    component_evidence: Mapping[UUID, Mapping[str, Any]],
) -> tuple[tuple[BinaryComponent, ...], tuple[BinaryComponentFact, ...]]:
    raw_comps = details.get("components")
    if not isinstance(raw_comps, list):
        return (), ()
    versioned_vulns, unversioned_vulns = _index_vulnerable_components(
        active_findings, component_evidence
    )
    paired: list[tuple[BinaryComponent, BinaryComponentFact]] = []
    for item in raw_comps:
        if not isinstance(item, Mapping):
            continue
        name = _opt_str(item.get("name"))
        if name is None:
            continue
        version = _opt_str(item.get("version"))
        source = _opt_str(item.get("source")) or ""
        is_vuln = False
        if version is not None:
            folded = name.casefold()
            slug = _component_slug(name)
            is_vuln = (
                (folded, version) in versioned_vulns
                or (slug, version) in versioned_vulns
                or folded in unversioned_vulns
                or slug in unversioned_vulns
            )
        paired.append(
            (
                BinaryComponent(name=name, version=version, source=source),
                BinaryComponentFact(name=name, version=version, source=source, vulnerable=is_vuln),
            )
        )
    # Keep vulnerable components ahead of benign ones before applying the prompt cap.
    paired.sort(key=lambda entry: not entry[1].vulnerable)
    capped = paired[:MAX_BINARY_SUMMARY_COMPONENTS]
    return tuple(raw for raw, _ in capped), tuple(fact for _, fact in capped)


def _build_hardening_summary(
    binary_map: Mapping[str, Any], *, top_format: str = ""
) -> dict[str, Any]:
    raw_slices = binary_map.get("slices")
    if not isinstance(raw_slices, list) or not raw_slices:
        return {}
    slice_maps = [sl for sl in raw_slices if isinstance(sl, Mapping)]
    if not slice_maps:
        return {}
    missing: list[str] = []
    for sl in slice_maps:
        for flag in _missing_mitigations(sl, top_format=top_format):
            if flag not in missing:
                missing.append(flag)
    return {
        "slices": len(slice_maps),
        "stripped_slices": sum(1 for sl in slice_maps if sl.get("stripped") is True),
        "signed_slices": sum(1 for sl in slice_maps if sl.get("signed") is True),
        "missing_mitigations": missing[:20],
    }


def _missing_mitigations(sl: Mapping[str, Any], *, top_format: str = "") -> list[str]:
    h = _submap(sl, "hardening")
    sl_format = _opt_str(sl.get("format")) or ""
    ftype = _opt_str(sl.get("file_type")) or ""
    if sl_format == "elf":
        return _missing_elf_mitigations(ftype, h)
    if sl_format == "pe":
        return _missing_pe_mitigations(_opt_int(sl.get("bitness")) or 0, h)
    return _missing_macho_mitigations(ftype, h, is_ipa=top_format == "ipa")


def _missing_elf_mitigations(ftype: str, h: Mapping[str, Any]) -> list[str]:
    missing: list[str] = []
    is_relocatable = ftype == "relocatable"
    if ftype == "executable" and h.get("pie") is False:
        missing.append("pie")
    if ftype in {"executable", "shared_library"} and h.get("nx") is False:
        missing.append("nx")
    if not is_relocatable:
        missing.extend(key for key in ("stack_canary", "fortify") if h.get(key) is False)
        if h.get("relro") in {"none", "partial"}:
            missing.append(f"relro:{h['relro']}")
    if isinstance(h.get("unsafe_rpath"), list) and h["unsafe_rpath"]:
        missing.append("unsafe_rpath")
    return missing


def _missing_pe_mitigations(bitness: int, h: Mapping[str, Any]) -> list[str]:
    keys = (
        ("dynamic_base", "high_entropy_va", "nx_compat", "cfg", "signed")
        if bitness == 64  # noqa: PLR2004
        else ("dynamic_base", "nx_compat", "cfg", "signed")
    )
    return [key for key in keys if h.get(key) is False]


def _missing_macho_mitigations(
    ftype: str, h: Mapping[str, Any], *, is_ipa: bool = False
) -> list[str]:
    missing: list[str] = []
    if ftype == "executable" and h.get("pie") is False:
        missing.append("pie")
    if h.get("signed") is False:
        missing.append("signed")
    if is_ipa:
        # macOS-only CS_RUNTIME does not apply to iOS; iOS entitlements/posture own get_task_allow.
        return missing
    if h.get("hardened_runtime") is False:
        missing.append("hardened_runtime")
    if h.get("get_task_allow") is True:
        missing.append("get_task_allow")
    return missing


def _build_signing_summary(
    fmt: str,
    binary_map: Mapping[str, Any],
    android_map: Mapping[str, Any] | None,
    ios_map: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Boolean/enum-only signing posture: never include cert subjects, issuers, or team PII."""
    if android_map is not None:
        return _android_signing_summary(android_map)
    if ios_map is not None:
        return _ios_signing_summary(binary_map, ios_map)
    if fmt == "elf":
        return {}
    raw_slices = binary_map.get("slices")
    if isinstance(raw_slices, list) and raw_slices:
        flags = [bool(sl.get("signed")) for sl in raw_slices if isinstance(sl, Mapping)]
        if flags:
            return {"signed": all(flags)}
    return {}


def _android_signing_summary(android_map: Mapping[str, Any]) -> dict[str, Any]:
    raw_signing = _submap(android_map, "signing")
    if not raw_signing:
        return {}
    summary: dict[str, Any] = {}
    if isinstance(raw_signing.get("signed"), bool):
        summary["signed"] = raw_signing["signed"]
    schemes = _str_list(raw_signing.get("schemes"))
    if schemes:
        summary["schemes"] = schemes
    raw_certs = raw_signing.get("certificates")
    if isinstance(raw_certs, list):
        summary["has_debug_cert"] = any(
            isinstance(cert, Mapping) and cert.get("is_debug") is True for cert in raw_certs
        )
        summary["self_signed"] = any(
            isinstance(cert, Mapping) and cert.get("self_signed") is True for cert in raw_certs
        )
    return summary


def _ios_signing_summary(
    binary_map: Mapping[str, Any], ios_map: Mapping[str, Any]
) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    raw_mp = _submap(ios_map, "mobileprovision")
    if profile_type := _opt_str(raw_mp.get("profile_type")):
        summary["profile_type"] = profile_type
    if isinstance(raw_mp.get("provisions_all_devices"), bool):
        summary["provisions_all_devices"] = raw_mp["provisions_all_devices"]
    raw_ent = _submap(ios_map, "entitlements")
    if aps_env := _opt_str(raw_ent.get("aps_environment")):
        summary["aps_environment"] = aps_env
    raw_slices = binary_map.get("slices")
    if isinstance(raw_slices, list) and raw_slices:
        flags = [bool(sl.get("signed")) for sl in raw_slices if isinstance(sl, Mapping)]
        if flags:
            summary["all_slices_signed"] = all(flags)
    return summary


def _extract_build_metadata(android_sdks_map: Mapping[str, Any]) -> dict[str, Any]:
    raw_build = _submap(android_sdks_map, "build_metadata")
    return {
        key: val
        for key in ("agp_version", "build_system", "build_system_version", "kotlin_version")
        if (val := _opt_str(raw_build.get(key))) is not None
    }


def _extract_frameworks(
    android_sdks_map: Mapping[str, Any], ios_map: Mapping[str, Any] | None
) -> tuple[str, ...]:
    names: list[str] = []
    if ios_map is not None:
        raw_fws = ios_map.get("frameworks")
        if isinstance(raw_fws, list):
            for fw in raw_fws:
                if (
                    isinstance(fw, Mapping)
                    and (name := _opt_str(fw.get("name")))
                    and name not in names
                ):
                    names.append(name)
    raw_sdks = android_sdks_map.get("sdks")
    if isinstance(raw_sdks, list):
        for sdk in raw_sdks:
            if (
                isinstance(sdk, Mapping)
                and (name := _opt_str(sdk.get("name")))
                and name not in names
            ):
                names.append(name)
    return tuple(names[:MAX_BINARY_SUMMARY_FRAMEWORKS])


def _extract_privacy_sdks(
    android_sdks_map: Mapping[str, Any], ios_map: Mapping[str, Any] | None
) -> tuple[tuple[BinaryPrivacySdkFact, ...], tuple[str, ...]]:
    sdks: list[BinaryPrivacySdkFact] = []
    categories: list[str] = []
    seen_names: set[str] = set()

    raw_summary = _submap(android_sdks_map, "summary")
    for cat in _str_list(raw_summary.get("tracker_categories")):
        if cat not in categories:
            categories.append(cat)

    _append_android_privacy_sdks(android_sdks_map, sdks, categories, seen_names)
    if ios_map is not None:
        _append_ios_privacy_sdks(ios_map, sdks, categories, seen_names)

    return tuple(sdks), tuple(categories)


def _append_android_privacy_sdks(
    android_sdks_map: Mapping[str, Any],
    sdks: list[BinaryPrivacySdkFact],
    categories: list[str],
    seen_names: set[str],
) -> None:
    sources = (
        (android_sdks_map.get("sdks"), True),
        (android_sdks_map.get("trackers"), False),
    )
    for raw_items, require_tracker_flag in sources:
        if not isinstance(raw_items, list):
            continue
        for item in raw_items:
            if not isinstance(item, Mapping):
                continue
            if require_tracker_flag and item.get("is_tracker") is not True:
                continue
            name = _opt_str(item.get("name"))
            if name is None or name.lower() in seen_names:
                continue
            seen_names.add(name.lower())
            cat = _opt_str(item.get("category")) or "tracker"
            if cat not in categories:
                categories.append(cat)
            sdks.append(
                BinaryPrivacySdkFact(
                    name=name,
                    package=_opt_str(item.get("package")),
                    category=cat,
                    versions=tuple(_str_list(item.get("versions"))[:5]),
                    vulnerable=item.get("vulnerable") is True,
                )
            )


def _append_ios_privacy_sdks(
    ios_map: Mapping[str, Any],
    sdks: list[BinaryPrivacySdkFact],
    categories: list[str],
    seen_names: set[str],
) -> None:
    raw_fws = ios_map.get("frameworks")
    if not isinstance(raw_fws, list):
        return
    for fw in raw_fws:
        if not isinstance(fw, Mapping):
            continue
        name = _opt_str(fw.get("name"))
        if name is None or name.lower() in seen_names:
            continue
        cat = _match_ios_privacy_category(name)
        if cat is None:
            continue
        seen_names.add(name.lower())
        if cat not in categories:
            categories.append(cat)
        version = _opt_str(fw.get("short_version")) or _opt_str(fw.get("version"))
        sdks.append(
            BinaryPrivacySdkFact(
                name=name,
                package=_opt_str(fw.get("bundle_id")),
                category=cat,
                versions=(version,) if version else (),
            )
        )


def _match_ios_privacy_category(name: str) -> str | None:
    lowered = name.lower()
    for marker, category in _IOS_PRIVACY_SDK_CATEGORIES:
        if marker in lowered:
            return category
    return None


def _build_capabilities(
    *,
    details: Mapping[str, Any],
    all_libs: tuple[str, ...],
    components_facts: tuple[BinaryComponentFact, ...],
    android_map: Mapping[str, Any] | None,
    android_sdks_map: Mapping[str, Any],
    ios_map: Mapping[str, Any] | None,
    linked_rows: Sequence[tuple[AssetType, str]],
) -> BinaryCapabilityFacts:
    net_libs: list[str] = [lib for lib in all_libs if is_binary_network_library(lib)]
    crypto_libs: list[str] = [
        lib for lib in all_libs if any(marker in lib.lower() for marker in _CRYPTO_MARKERS)
    ]
    ipc_signals: list[str] = [
        lib for lib in all_libs if any(marker in lib.lower() for marker in _IPC_LIB_MARKERS)
    ]

    _append_native_component_capability_libs(components_facts, net_libs, crypto_libs)

    dangerous_perms: tuple[str, ...] = ()
    other_perms: tuple[str, ...] = ()
    total_perms = 0
    mobile_posture: dict[str, Any] = {}

    if android_map is not None:
        dangerous_perms, other_perms, total_perms = _android_permissions(android_map)
        ipc_signals.extend(_android_ipc_signals(android_map))
        mobile_posture = _android_posture(android_map)
        _append_android_capability_libs(android_sdks_map, net_libs, crypto_libs)
    elif ios_map is not None:
        dangerous_perms, other_perms, total_perms = _ios_permissions(ios_map)
        ipc_signals.extend(_ios_ipc_signals(ios_map))
        mobile_posture = _ios_posture(ios_map)
        raw_fws = ios_map.get("frameworks")
        if isinstance(raw_fws, list):
            for fw in raw_fws:
                if not isinstance(fw, Mapping):
                    continue
                name = _opt_str(fw.get("name"))
                if not name:
                    continue
                lowered = name.lower()
                if any(m in lowered for m in _IOS_NET_FRAMEWORK_MARKERS) and name not in net_libs:
                    net_libs.append(name)
                if any(m in lowered for m in _CRYPTO_MARKERS) and name not in crypto_libs:
                    crypto_libs.append(name)

    linked_assets = tuple(
        f"{val} ({atype.value})" for atype, val in linked_rows[:MAX_BINARY_SUMMARY_ENDPOINTS]
    )
    static_refs = _submap(details, "static_references")
    external_refs = tuple(_str_list(static_refs.get("info_only"))[:MAX_BINARY_SUMMARY_ENDPOINTS])

    return BinaryCapabilityFacts(
        network_libraries=tuple(net_libs[:MAX_BINARY_SUMMARY_LIBRARIES]),
        crypto_libraries=tuple(crypto_libs[:MAX_BINARY_SUMMARY_LIBRARIES]),
        ipc_signals=tuple(dict.fromkeys(ipc_signals))[:MAX_BINARY_SUMMARY_IPC_SIGNALS],
        dangerous_permissions=dangerous_perms[:MAX_BINARY_SUMMARY_PERMISSIONS],
        other_permissions=other_perms[:MAX_BINARY_SUMMARY_PERMISSIONS],
        total_permissions_count=total_perms,
        linked_assets=linked_assets,
        external_references=external_refs,
        mobile_posture=MappingProxyType(mobile_posture),
    )


def _append_native_component_capability_libs(
    components_facts: Sequence[BinaryComponentFact],
    net_libs: list[str],
    crypto_libs: list[str],
) -> None:
    for comp in components_facts:
        lowered = comp.name.lower()
        slug = _component_slug(comp.name)
        if (
            slug in _NATIVE_NETWORK_COMPONENT_SLUGS or is_binary_network_library(comp.name)
        ) and comp.name not in net_libs:
            net_libs.append(comp.name)
        if (
            slug in _NATIVE_CRYPTO_COMPONENT_SLUGS
            or any(marker in lowered for marker in _CRYPTO_MARKERS)
        ) and comp.name not in crypto_libs:
            crypto_libs.append(comp.name)


def _append_android_capability_libs(
    android_sdks_map: Mapping[str, Any],
    net_libs: list[str],
    crypto_libs: list[str],
) -> None:
    raw_sdks = android_sdks_map.get("sdks")
    if not isinstance(raw_sdks, list):
        return
    for sdk in raw_sdks:
        if not isinstance(sdk, Mapping):
            continue
        name = _opt_str(sdk.get("name"))
        if not name:
            continue
        category = (_opt_str(sdk.get("category")) or "").lower()
        lowered = name.lower()
        pkg_lower = (_opt_str(sdk.get("package")) or "").lower()
        is_net = category == "networking" or any(
            m in lowered or m in pkg_lower for m in _ANDROID_NET_SDK_MARKERS
        )
        if is_net and name not in net_libs:
            net_libs.append(name)
        is_crypto = category == "crypto" or any(
            m in lowered or m in pkg_lower for m in _CRYPTO_MARKERS
        )
        if is_crypto and name not in crypto_libs:
            crypto_libs.append(name)


def _android_permissions(
    android_map: Mapping[str, Any],
) -> tuple[tuple[str, ...], tuple[str, ...], int]:
    all_perms = list(dict.fromkeys(_str_list(android_map.get("permissions"))))
    dangerous = list(dict.fromkeys(_str_list(android_map.get("dangerous_permissions"))))
    dangerous_set = set(dangerous)
    other = sorted(
        (perm for perm in all_perms if perm not in dangerous_set),
        key=lambda perm: (perm not in _PRIORITY_ANDROID_PERMS, perm.lower()),
    )
    return tuple(dangerous), tuple(other), len(all_perms)


def _android_ipc_signals(android_map: Mapping[str, Any]) -> list[str]:
    signals: list[str] = []
    raw_exported = android_map.get("exported_components")
    if isinstance(raw_exported, list):
        ordered = sorted(
            (comp for comp in raw_exported if isinstance(comp, Mapping)),
            key=lambda comp: (
                comp.get("protected") is True,
                comp.get("is_launcher") is True,
                _opt_str(comp.get("kind")) or "",
                _opt_str(comp.get("name")) or "",
            ),
        )
        for comp in ordered:
            kind = _opt_str(comp.get("kind"))
            name = _opt_str(comp.get("name"))
            if not kind or not name:
                continue
            status = (
                "launcher"
                if comp.get("is_launcher") is True
                else "protected"
                if comp.get("protected") is True
                else "unprotected"
            )
            signals.append(f"{kind}:{name} ({status})")
    raw_links = android_map.get("deep_links")
    if isinstance(raw_links, list):
        for link in raw_links:
            if not isinstance(link, Mapping):
                continue
            host = _opt_str(link.get("host"))
            if not host:
                continue
            scheme = _opt_str(link.get("scheme")) or "*"
            signals.append(f"{scheme}://{host}")
    return signals


def _android_posture(android_map: Mapping[str, Any]) -> dict[str, Any]:
    posture: dict[str, Any] = {}
    for key in ("min_sdk", "target_sdk", "effective_target_sdk"):
        val = _opt_int(android_map.get(key))
        if val is not None:
            posture[key] = val
    for key in ("debuggable", "allow_backup"):
        val = android_map.get(key)
        if isinstance(val, bool):
            posture[key] = val
    if "allow_backup" in android_map and android_map["allow_backup"] is None:
        posture["allow_backup"] = android_map.get("data_extraction_rules") is not True
    nsc = _submap(android_map, "network_security_config")
    effective_target_sdk = _opt_int(android_map.get("effective_target_sdk"))
    uses_cleartext = android_map.get("uses_cleartext_traffic")
    posture["cleartext_permitted"] = _cleartext_permitted(
        nsc,
        uses_cleartext if isinstance(uses_cleartext, bool) else None,
        effective_target_sdk,
    )
    debug_overrides = (
        android_map.get("debuggable") is True and nsc.get("debug_overrides_user_cas") is True
    )
    if (
        nsc.get("base_trusts_user_cas") is True
        or bool(nsc.get("user_ca_domains"))
        or debug_overrides
    ):
        posture["base_trusts_user_cas"] = True
    raw_exported = android_map.get("exported_components")
    if isinstance(raw_exported, list):
        posture["exported_unprotected_count"] = sum(
            1
            for comp in raw_exported
            if isinstance(comp, Mapping)
            and comp.get("protected") is False
            and comp.get("is_launcher") is not True
        )
    raw_links = android_map.get("deep_links")
    if isinstance(raw_links, list):
        posture["deep_links_count"] = len(raw_links)
    return posture


def _cleartext_permitted(
    nsc: Mapping[str, Any],
    uses_cleartext_traffic: bool | None,
    effective_target_sdk: int | None,
) -> bool:
    under_28 = (
        effective_target_sdk is not None
        and effective_target_sdk < _CLEARTEXT_DEFAULT_MIN_TARGET_SDK
    )
    if nsc.get("parsed") is True:
        if nsc.get("base_cleartext_permitted") is True:
            return True
        domains = _str_list(nsc.get("cleartext_domains"))
        if any(not _is_loopback_domain(dom) for dom in domains):
            return True
        if nsc.get("base_cleartext_permitted") is False:
            return False
        return under_28
    if uses_cleartext_traffic is not None:
        return uses_cleartext_traffic
    return under_28


def _is_loopback_domain(domain: str) -> bool:
    norm = domain.strip().lower().removeprefix("*.")
    if norm in {"localhost", "10.0.2.2"} or norm.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(norm).is_loopback
    except ValueError:
        return False


def _ios_permissions(ios_map: Mapping[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...], int]:
    usage = list(dict.fromkeys(_str_list(ios_map.get("usage_descriptions"))))
    bg = [
        f"background:{mode}" for mode in dict.fromkeys(_str_list(ios_map.get("background_modes")))
    ]
    raw_ent = _submap(ios_map, "entitlements")
    notable_ent_keys = {
        "get-task-allow",
        "keychain-access-groups",
        "com.apple.security.application-groups",
        "aps-environment",
    }
    ent_items = [
        f"entitlement:{key}"
        for key in dict.fromkeys(_str_list(raw_ent.get("keys")))
        if key in notable_ent_keys
    ]
    other = [*bg, *ent_items]
    return tuple(usage), tuple(other), len(usage) + len(other)


def _ios_ipc_signals(ios_map: Mapping[str, Any]) -> list[str]:
    signals: list[str] = []
    for scheme in _str_list(ios_map.get("custom_url_schemes")):
        signals.append(f"url_scheme:{scheme}")
    raw_assoc = ios_map.get("associated_domains")
    if isinstance(raw_assoc, list):
        for entry in raw_assoc:
            if isinstance(entry, Mapping) and (raw := _opt_str(entry.get("raw"))):
                signals.append(f"associated_domain:{raw}")
    raw_ent = _submap(ios_map, "entitlements")
    for grp in _str_list(raw_ent.get("application_groups")):
        signals.append(f"app_group:{grp}")
    for grp in _str_list(raw_ent.get("keychain_access_groups")):
        signals.append(f"keychain_group:{grp}")
    if ios_map.get("file_sharing_enabled") is True:
        signals.append("file_sharing_enabled")
    return signals


def _supports_pre_ios10(min_os_version: str | None) -> bool:
    if not min_os_version:
        return False
    major = min_os_version.strip().split(".", 1)[0]
    return major.isdigit() and int(major) < _IOS_ATS_OVERRIDE_MIN_MAJOR


def _apply_ios_ats_posture(
    posture: dict[str, Any], raw_ats: Mapping[str, Any], min_os: str | None
) -> None:
    has_override = bool(
        raw_ats.get("has_fine_grained_override") is True
        or raw_ats.get("allows_local_networking") is True
        or raw_ats.get("allows_arbitrary_loads_in_web_content") is True
        or raw_ats.get("allows_arbitrary_loads_for_media") is True
    )
    pre_ios10 = _supports_pre_ios10(min_os)
    raw_arbitrary = raw_ats.get("allows_arbitrary_loads")
    if isinstance(raw_arbitrary, bool):
        effective_arbitrary = raw_arbitrary and (not has_override or pre_ios10)
        posture["ats_allows_arbitrary_loads"] = effective_arbitrary
        if raw_arbitrary and has_override and pre_ios10:
            posture["ats_arbitrary_loads_pre_ios10_only"] = True
    if has_override:
        posture["ats_has_ios10_override"] = True
    for ats_key, posture_key in (
        ("allows_local_networking", "ats_allows_local_networking"),
        ("allows_arbitrary_loads_in_web_content", "ats_allows_arbitrary_loads_in_web_content"),
        ("allows_arbitrary_loads_for_media", "ats_allows_arbitrary_loads_for_media"),
    ):
        if raw_ats.get(ats_key) is True:
            posture[posture_key] = True
    if isinstance(raw_ats.get("exception_domains"), list):
        posture["ats_exception_domains_count"] = len(raw_ats["exception_domains"])


def _ios_posture(ios_map: Mapping[str, Any]) -> dict[str, Any]:
    posture: dict[str, Any] = {}
    min_os = _opt_str(ios_map.get("min_os_version"))
    if min_os:
        posture["min_os_version"] = min_os
    raw_ent = _submap(ios_map, "entitlements")
    raw_mp = _submap(ios_map, "mobileprovision")
    mp_gta = raw_mp.get("get_task_allow") is True
    explicit_gta = raw_ent.get("explicit_get_task_allow")
    if isinstance(raw_ent.get("get_task_allow"), bool) or mp_gta:
        posture["get_task_allow"] = (raw_ent.get("get_task_allow") is True) or (
            explicit_gta is not False and mp_gta
        )
    _apply_ios_ats_posture(posture, _submap(ios_map, "ats"), min_os)
    raw_enc = _submap(ios_map, "encryption")
    if isinstance(raw_enc.get("any_encrypted"), bool):
        posture["any_encrypted"] = raw_enc["any_encrypted"]
    if isinstance(ios_map.get("file_sharing_enabled"), bool):
        posture["file_sharing_enabled"] = ios_map["file_sharing_enabled"]
    if isinstance(ios_map.get("custom_url_schemes"), list):
        posture["custom_url_schemes_count"] = len(ios_map["custom_url_schemes"])
    if isinstance(ios_map.get("associated_domains"), list):
        posture["associated_domains_count"] = len(ios_map["associated_domains"])
    return posture


def _find_previous_binary_version(session: Session, org_id: UUID, current: Asset) -> Asset | None:
    """Resolve the previous build of the same app within `org_id`.

    Checks explicit `upload.previous_asset_id` first, then falls back to the latest earlier
    completed-scan binary matching `android.package` or `ios.bundle_id`. Never guesses native
    binaries by filename.
    """
    details = current.details if isinstance(current.details, Mapping) else {}
    prev_raw = _opt_str(_submap(details, "upload").get("previous_asset_id"))
    if prev_raw is not None:
        try:
            prev_uuid = UUID(prev_raw)
        except ValueError:
            prev_uuid = None
        if prev_uuid is not None and prev_uuid != current.id:
            linked = session.scalars(
                scoped(Asset, org_id).where(
                    Asset.id == prev_uuid,
                    Asset.type == AssetType.BINARY,
                    Asset.parent_id.is_(None),
                )
            ).one_or_none()
            if linked is not None:
                return linked

    android_pkg = _opt_str(_submap(details, "android").get("package"))
    ios_bundle = _opt_str(_submap(details, "ios").get("bundle_id"))
    match_clauses = []
    if android_pkg:
        match_clauses.append(Asset.details["android"]["package"].astext == android_pkg)
    if ios_bundle:
        match_clauses.append(Asset.details["ios"]["bundle_id"].astext == ios_bundle)
    if not match_clauses:
        return None

    has_completed_scan = exists(
        select(Scan.id).where(
            Scan.org_id == Asset.org_id,
            Scan.root_asset_id == Asset.id,
            Scan.status == ScanStatus.COMPLETED,
        )
    )
    earlier = (Asset.created_at < current.created_at) | (
        (Asset.created_at == current.created_at) & (Asset.id < current.id)
    )
    return session.scalars(
        scoped(Asset, org_id)
        .where(
            Asset.type == AssetType.BINARY,
            Asset.parent_id.is_(None),
            Asset.id != current.id,
            or_(*match_clauses),
            earlier,
            has_completed_scan,
        )
        .order_by(Asset.created_at.desc(), Asset.id.desc())
        .limit(1)
    ).first()


def _compute_version_diff(
    session: Session,
    org_id: UUID,
    previous: Asset,
    current: Asset,
    *,
    current_findings: Sequence[Finding],
    current_linked_rows: Sequence[tuple[AssetType, str]],
) -> BinaryVersionDiff:
    prev_details = previous.details if isinstance(previous.details, Mapping) else {}
    curr_details = current.details if isinstance(current.details, Mapping) else {}
    prev_ios = prev_details.get("ios") if isinstance(prev_details.get("ios"), Mapping) else None
    curr_ios = curr_details.get("ios") if isinstance(curr_details.get("ios"), Mapping) else None
    prev_android = (
        prev_details.get("android") if isinstance(prev_details.get("android"), Mapping) else None
    )

    prev_perms, prev_dangerous = _version_permissions(prev_details)
    curr_perms, curr_dangerous = _version_permissions(curr_details)

    prev_linked = _load_linked_assets(session, org_id, previous.id)
    prev_endpoints = _version_endpoints(prev_details, prev_linked)
    curr_endpoints = _version_endpoints(curr_details, current_linked_rows)

    prev_components = _version_components(prev_details)
    curr_components = _version_components(curr_details)
    added_comps, removed_comps, updated_comps = _diff_components(prev_components, curr_components)

    prev_exported = _version_exported(prev_details)
    curr_exported = _version_exported(curr_details)

    prev_privacy = {
        sdk.name
        for sdk in _extract_privacy_sdks(_submap(prev_details, "android_sdks"), prev_ios)[0]
    }
    curr_privacy = {
        sdk.name
        for sdk in _extract_privacy_sdks(_submap(curr_details, "android_sdks"), curr_ios)[0]
    }

    prev_findings = list(
        session.scalars(
            scoped(Finding, org_id).where(
                Finding.asset_id == previous.id,
                Finding.status.in_(ACTIVE_STATUSES),
                Finding.suppressed.is_(False),
                Finding.rule_id.like("binary.%"),
            )
        ).all()
    )
    new_rules, resolved_rules = _diff_finding_rules(prev_findings, current_findings)

    return BinaryVersionDiff(
        previous_version=_version_label(_submap(prev_details, "binary"), prev_android, prev_ios),
        previous_short_sha256=previous.value.removeprefix(BINARY_PREFIX)[:_SHORT_DIGEST],
        added_permissions=_sorted_diff(curr_perms - prev_perms),
        removed_permissions=_sorted_diff(prev_perms - curr_perms),
        added_dangerous_permissions=_sorted_diff(curr_dangerous - prev_dangerous),
        removed_dangerous_permissions=_sorted_diff(prev_dangerous - curr_dangerous),
        added_endpoints=_sorted_diff(curr_endpoints - prev_endpoints),
        removed_endpoints=_sorted_diff(prev_endpoints - curr_endpoints),
        added_components=added_comps,
        removed_components=removed_comps,
        updated_components=updated_comps,
        added_exported_components=_sorted_diff(curr_exported - prev_exported),
        removed_exported_components=_sorted_diff(prev_exported - curr_exported),
        added_privacy_sdks=_sorted_diff(curr_privacy - prev_privacy),
        removed_privacy_sdks=_sorted_diff(prev_privacy - curr_privacy),
        previous_open_findings=len(prev_findings),
        current_open_findings=len(current_findings),
        new_finding_rules=new_rules,
        resolved_finding_rules=resolved_rules,
    )


def _version_permissions(details: Mapping[str, Any]) -> tuple[set[str], set[str]]:
    android_map = _submap(details, "android")
    if android_map:
        dangerous = set(_str_list(android_map.get("dangerous_permissions")))
        all_perms = set(_str_list(android_map.get("permissions"))) | dangerous
        return all_perms, dangerous
    ios_map = _submap(details, "ios")
    if ios_map:
        usage, other, _ = _ios_permissions(ios_map)
        return set(usage) | set(other), set()
    return set(), set()


def _version_endpoints(
    details: Mapping[str, Any], linked_rows: Sequence[tuple[AssetType, str]]
) -> set[str]:
    endpoints = {value for _, value in linked_rows}
    static_refs = _submap(details, "static_references")
    endpoints.update(_str_list(static_refs.get("info_only")))
    return endpoints


def _version_components(details: Mapping[str, Any]) -> dict[str, tuple[str, frozenset[str]]]:
    """Map normalized component key -> (display_name, complete version set)."""
    display_by_key: dict[str, str] = {}
    versions_by_key: dict[str, set[str]] = {}

    def _record(key: str, display: str, versions: Sequence[str]) -> None:
        display_by_key.setdefault(key, display)
        bucket = versions_by_key.setdefault(key, set())
        bucket.update(versions)

    raw_native = details.get("components")
    if isinstance(raw_native, list):
        for item in raw_native:
            if not isinstance(item, Mapping):
                continue
            name = _opt_str(item.get("name"))
            if name:
                ver = _opt_str(item.get("version"))
                _record(f"native:{name.lower()}", name, (ver,) if ver else ())
    raw_sdks = _submap(details, "android_sdks").get("sdks")
    if isinstance(raw_sdks, list):
        for item in raw_sdks:
            if not isinstance(item, Mapping):
                continue
            name = _opt_str(item.get("name"))
            pkg = _opt_str(item.get("package"))
            if not name and not pkg:
                continue
            label = pkg or name or ""
            _record(f"android:{label.lower()}", label, _str_list(item.get("versions")))
    raw_fws = _submap(details, "ios").get("frameworks")
    if isinstance(raw_fws, list):
        for item in raw_fws:
            if not isinstance(item, Mapping):
                continue
            name = _opt_str(item.get("name"))
            if name:
                ver = _opt_str(item.get("short_version")) or _opt_str(item.get("version"))
                _record(f"ios:{name.lower()}", name, (ver,) if ver else ())
    return {key: (display_by_key[key], frozenset(versions_by_key[key])) for key in display_by_key}


def _format_version_set(
    versions: frozenset[str], *, limit: int = _MAX_VERSION_DIFF_ITEMS_PER_COMP
) -> str:
    ordered = sorted(versions)
    if len(ordered) <= limit:
        return ", ".join(ordered)
    return f"{', '.join(ordered[:limit])} (+{len(ordered) - limit} more)"


def _diff_components(
    prev: Mapping[str, tuple[str, frozenset[str]]],
    curr: Mapping[str, tuple[str, frozenset[str]]],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    added = [
        f"{name} {_format_version_set(vers)}".strip()
        for key, (name, vers) in curr.items()
        if key not in prev
    ]
    removed = [
        f"{name} {_format_version_set(vers)}".strip()
        for key, (name, vers) in prev.items()
        if key not in curr
    ]
    updated: list[str] = []
    for key, (name, new_vers) in curr.items():
        if key not in prev:
            continue
        _, old_vers = prev[key]
        if old_vers == new_vers:
            continue
        removed_v = old_vers - new_vers
        added_v = new_vers - old_vers
        if removed_v and added_v:
            updated.append(
                f"{name}: {_format_version_set(removed_v)} -> {_format_version_set(added_v)}"
            )
        elif added_v:
            updated.append(f"{name}: added {_format_version_set(added_v)}")
        elif removed_v:
            updated.append(f"{name}: removed {_format_version_set(removed_v)}")
    return (
        tuple(sorted(added)[:MAX_BINARY_SUMMARY_DIFF_ITEMS]),
        tuple(sorted(removed)[:MAX_BINARY_SUMMARY_DIFF_ITEMS]),
        tuple(sorted(updated)[:MAX_BINARY_SUMMARY_DIFF_ITEMS]),
    )


def _version_exported(details: Mapping[str, Any]) -> set[str]:
    exported: set[str] = set()
    android_map = _submap(details, "android")
    raw_exported = android_map.get("exported_components")
    if isinstance(raw_exported, list):
        for comp in raw_exported:
            if isinstance(comp, Mapping):
                kind = _opt_str(comp.get("kind"))
                name = _opt_str(comp.get("name"))
                if kind and name:
                    exported.add(f"{kind}:{name}")
    ios_map = _submap(details, "ios")
    exported.update(_str_list(ios_map.get("custom_url_schemes")))
    return exported


def _diff_finding_rules(
    prev_findings: Sequence[Finding], curr_findings: Sequence[Finding]
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    def _key(finding: Finding) -> tuple[str, str]:
        if finding.rule_id.startswith("binary.secrets."):
            return (finding.rule_id, finding.rule_id)
        return (finding.rule_id, finding.location or "")

    prev_counts = Counter(_key(f) for f in prev_findings)
    curr_counts = Counter(_key(f) for f in curr_findings)
    new_counter = curr_counts - prev_counts
    resolved_counter = prev_counts - curr_counts
    new_rules = sorted({rule_id for rule_id, _ in new_counter})
    resolved_rules = sorted({rule_id for rule_id, _ in resolved_counter})
    return (
        tuple(new_rules[:MAX_BINARY_SUMMARY_DIFF_RULES]),
        tuple(resolved_rules[:MAX_BINARY_SUMMARY_DIFF_RULES]),
    )


def _sorted_diff(items: set[str]) -> tuple[str, ...]:
    return tuple(sorted(items)[:MAX_BINARY_SUMMARY_DIFF_ITEMS])


def _resolve_format(
    binary_map: Mapping[str, Any],
    upload_map: Mapping[str, Any],
    android_map: Mapping[str, Any] | None,
    ios_map: Mapping[str, Any] | None,
) -> str:
    fmt = _opt_str(binary_map.get("format"))
    if fmt is not None:
        return fmt.lower()
    if android_map is not None:
        return "apk"
    if ios_map is not None:
        return "ipa"
    hint = _opt_str(upload_map.get("format_hint"))
    if hint is not None:
        return _BINARY_FORMAT_HINT_MAP.get(hint.lower(), "unknown")
    return "unknown"


def _package_id(
    android_map: Mapping[str, Any] | None, ios_map: Mapping[str, Any] | None
) -> str | None:
    if android_map is not None and (pkg := _opt_str(android_map.get("package"))):
        return pkg
    if ios_map is not None and (bid := _opt_str(ios_map.get("bundle_id"))):
        return bid
    return None


def _display_name(
    ios_map: Mapping[str, Any] | None,
    package_id: str | None,
    filename: str,
    short_sha: str,
) -> str:
    if ios_map is not None:
        for key in ("display_name", "bundle_name", "bundle_id"):
            if val := _opt_str(ios_map.get(key)):
                return val
    if package_id is not None:
        return package_id
    if filename:
        return filename
    return f"{BINARY_PREFIX}{short_sha}"


def _version_label(
    binary_map: Mapping[str, Any],
    android_map: Mapping[str, Any] | None,
    ios_map: Mapping[str, Any] | None,
) -> str | None:
    if android_map is not None:
        v_name = _opt_str(android_map.get("version_name"))
        v_code = _opt_str(android_map.get("version_code"))
        if v_name and v_code:
            return f"{v_name} ({v_code})"
        return v_name or v_code
    if ios_map is not None:
        short_v = _opt_str(ios_map.get("short_version"))
        build_v = _opt_str(ios_map.get("version"))
        if short_v and build_v and short_v != build_v:
            return f"{short_v} ({build_v})"
        return short_v or build_v
    slices = binary_map.get("slices")
    if isinstance(slices, list) and len(slices) == 1 and isinstance(slices[0], Mapping):
        return _opt_str(slices[0].get("soname"))
    return None


def _arch_summary(binary_map: Mapping[str, Any], fmt: str) -> str:
    slices = binary_map.get("slices")
    if not isinstance(slices, list) or not slices:
        if fmt == "apk":
            return "DEX (no native libs)"
        if fmt == "ipa":
            return "No Mach-O slices"
        return ""
    if fmt == "apk":
        abis = sorted(
            {abi for sl in slices if isinstance(sl, Mapping) and (abi := _opt_str(sl.get("abi")))}
        )
        return ", ".join(abis) if abis else "ELF"
    if len(slices) == 1 and isinstance(slices[0], Mapping):
        arch = _opt_str(slices[0].get("arch")) or "unknown"
        bitness = _opt_int(slices[0].get("bitness"))
        return f"{arch} ({bitness}-bit)" if bitness else arch
    arches = sorted(
        {arch for sl in slices if isinstance(sl, Mapping) and (arch := _opt_str(sl.get("arch")))}
    )
    return ", ".join(arches) if arches else f"{len(slices)} slices"


def _to_summary_diff(diff: scan_views.DiffSummary | None) -> SummaryDiff | None:
    if diff is None:
        return None
    return SummaryDiff(
        new_findings=_to_severity_counts(diff.new_findings),
        fixed_findings=_to_severity_counts(diff.fixed_findings),
        regressed_findings=_to_severity_counts(diff.regressed_findings),
        total_findings=_to_severity_counts(diff.total_findings),
        new_assets=_to_asset_changes(diff.new_assets),
        disappeared_assets=_to_asset_changes(diff.disappeared_assets),
    )


def _to_severity_counts(bucket: scan_views.SeverityBucket) -> SummarySeverityCounts:
    return SummarySeverityCounts(
        total=bucket.total,
        by_severity=tuple((sev, count) for sev, count in bucket.by_severity if count > 0),
    )


def _to_asset_changes(bucket: scan_views.DiffAssetBucket) -> SummaryAssetChanges:
    return SummaryAssetChanges(
        total=bucket.total,
        names=tuple(asset.value for asset in bucket.assets[:MAX_SUMMARY_DIFF_ASSETS]),
    )


def _submap(data: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    raw = data.get(key)
    return raw if isinstance(raw, Mapping) else {}


def _str_list(raw: object) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [item.strip() for item in raw if isinstance(item, str) and item.strip()]


def _opt_str(raw: object) -> str | None:
    return raw.strip() if isinstance(raw, str) and raw.strip() else None


def _opt_int(raw: object) -> int | None:
    return raw if isinstance(raw, int) and not isinstance(raw, bool) else None

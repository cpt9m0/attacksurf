"""Read side of the binaries UI (#108): list, detail, hardening matrix, and mobile panels.

Results are frozen dataclasses, so `web/` renders and serializes them without touching ORM rows.
Filenames, package IDs, paths, certificates, permissions, components, and endpoints are
scan-derived and untrusted: this module only shapes and bounds them, templates always escape them.
"""

import ipaddress
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from sqlalchemy import ColumnElement, case, func, or_, select
from sqlalchemy.orm import Session, aliased

from attacksurf.domain.artifacts import ArtifactKind
from attacksurf.domain.assets import BINARY_PREFIX, AssetNotFound, AssetType, RelationKind
from attacksurf.domain.findings import (
    ACTIVE_STATUSES,
    SEVERITY_RANK,
    Confidence,
    FindingStatus,
    Severity,
    severity_from_rank,
)
from attacksurf.domain.scans import ScanStatus
from attacksurf.infra.db.models import Artifact, Asset, AssetRelation, Evidence, Finding, Scan
from attacksurf.infra.db.tenancy import scoped

PAGE_SIZE = 25
MAX_FINDINGS = 200
MAX_SCANS = 10
MAX_VERSIONS = 25
MAX_SLICES = 64
MAX_LIBRARIES_SAMPLE = 8
MAX_ITEMS = 100
MAX_OCCURRENCES = 20
MAX_TEXT_LENGTH = 256
MAX_LONG_TEXT = 512
_SHORT_DIGEST = 12
_SHA256_LEN = 64
_SHA1_LEN = 40
_MD5_LEN = 32
_IOS_ATS_OVERRIDE_MIN_MAJOR = 10


class BinaryFindingCategory(StrEnum):
    """Finding groups for the binary detail page and list chips."""

    SECRETS = "secrets"
    COMPONENTS = "components"
    MOBILE = "mobile"
    HARDENING = "hardening"
    NETWORK = "network"
    OTHER = "other"


@dataclass(frozen=True)
class BinaryCategoryInfo:
    label: str
    description: str


BINARY_CATEGORY_ORDER = (
    BinaryFindingCategory.SECRETS,
    BinaryFindingCategory.COMPONENTS,
    BinaryFindingCategory.MOBILE,
    BinaryFindingCategory.HARDENING,
    BinaryFindingCategory.NETWORK,
    BinaryFindingCategory.OTHER,
)
BINARY_CATEGORY_INFO = {
    BinaryFindingCategory.SECRETS: BinaryCategoryInfo(
        "Secrets", "Credentials embedded in binary strings or mobile configuration files."
    ),
    BinaryFindingCategory.COMPONENTS: BinaryCategoryInfo(
        "Vulnerable components & SDKs",
        "Bundled native libraries, frameworks, or Android Maven SDKs matching known advisories.",
    ),
    BinaryFindingCategory.MOBILE: BinaryCategoryInfo(
        "Mobile platform & manifest",
        "Android manifest, Network Security Config, signing, iOS ATS, entitlement, or DRM checks.",
    ),
    BinaryFindingCategory.HARDENING: BinaryCategoryInfo(
        "Exploit mitigations",
        "Missing binary hardening flags or code signatures across slices and ABIs.",
    ),
    BinaryFindingCategory.NETWORK: BinaryCategoryInfo(
        "Endpoints & network",
        "Internal hosts and cleartext HTTP endpoints referenced inside the binary.",
    ),
    BinaryFindingCategory.OTHER: BinaryCategoryInfo(
        "Other binary findings",
        "Binary findings that do not fit another group.",
    ),
}

_FORMAT_LABELS = {
    "elf": "ELF",
    "pe": "PE",
    "macho": "Mach-O",
    "macho_fat": "Universal Mach-O",
    "apk": "Android APK",
    "ipa": "iOS IPA",
    "zip": "Mobile archive (ZIP)",
}
_HINT_LABELS = {
    "elf": "ELF",
    "pe": "PE",
    "macho": "Mach-O",
    "macho_fat": "Universal Mach-O",
    "zip": "Mobile archive (ZIP)",
}


@dataclass(frozen=True)
class BinaryCategoryCount:
    category: BinaryFindingCategory
    label: str
    count: int


@dataclass(frozen=True)
class BinaryHashes:
    sha256: str
    sha1: str | None = None
    md5: str | None = None


@dataclass(frozen=True)
class BinaryRow:
    id: UUID
    value: str
    short_sha256: str
    name: str
    package_id: str | None
    uploaded_as: str | None
    format_key: str | None
    format_label: str
    version: str | None
    arch_summary: str
    size_bytes: int | None
    uploaded_at: datetime
    is_active: bool
    tags: tuple[str, ...]
    open_findings: int
    max_severity: Severity | None
    categories: tuple[BinaryCategoryCount, ...]
    last_scan_id: UUID | None
    last_scan_status: ScanStatus | None
    last_scan_at: datetime | None


@dataclass(frozen=True)
class BinaryPage:
    items: tuple[BinaryRow, ...]
    page: int
    pages: int
    total: int


@dataclass(frozen=True)
class CertificateView:
    sha256: str
    subject: str
    issuer: str
    not_before: str | None
    not_after: str | None
    self_signed: bool = False
    is_debug: bool = False


@dataclass(frozen=True)
class SigningSummary:
    signed: bool | None
    status_label: str
    schemes: tuple[str, ...] = ()
    has_debug_cert: bool = False
    profile_name: str | None = None
    profile_type: str | None = None
    team_name: str | None = None
    team_ids: tuple[str, ...] = ()
    expiration_date: str | None = None
    provisions_all_devices: bool = False
    provisioned_devices_count: int = 0
    certificates: tuple[CertificateView, ...] = ()


@dataclass(frozen=True)
class HardeningCell:
    key: str
    label: str
    state: str  # "pass" | "partial" | "fail" | "info" | "na"
    value: str


@dataclass(frozen=True)
class SliceHardeningRow:
    target_label: str
    format: str
    abi: str | None
    arch: str
    bitness: int
    file_type: str
    stripped: bool
    soname: str | None
    libraries_count: int
    libraries_truncated: bool
    libraries_sample: tuple[str, ...]
    cells: tuple[HardeningCell, ...]


@dataclass(frozen=True)
class HardeningMatrix:
    columns: tuple[tuple[str, str], ...]
    rows: tuple[SliceHardeningRow, ...]
    empty_reason: str | None = None
    truncated: bool = False


@dataclass(frozen=True)
class NativeComponentView:
    name: str
    version: str | None
    source: str
    evidence: str
    cve_count: int = 0
    kev_count: int = 0
    max_cvss: float | None = None
    severity: Severity | None = None
    finding_id: UUID | None = None


@dataclass(frozen=True)
class AndroidSdkSummaryView:
    total_sdks: int
    versioned_sdks: int
    vulnerable_sdks: int
    tracker_count: int
    tracker_categories: tuple[str, ...]
    snapshot_id: str | None = None
    snapshot_synced_at: str | None = None


@dataclass(frozen=True)
class AndroidBuildView:
    agp_version: str | None = None
    build_system: str | None = None
    build_system_version: str | None = None
    kotlin_version: str | None = None


@dataclass(frozen=True)
class AndroidSdkView:
    name: str
    package: str | None
    versions: tuple[str, ...]
    category: str
    is_tracker: bool
    sources: tuple[str, ...]
    vulnerable: bool
    advisory_count: int = 0
    kev_count: int = 0
    max_cvss: float | None = None
    fixed_versions: tuple[str, ...] = ()
    severity: Severity | None = None
    finding_id: UUID | None = None


@dataclass(frozen=True)
class ComponentsPanel:
    native_components: tuple[NativeComponentView, ...]
    android_sdks_summary: AndroidSdkSummaryView | None
    android_build: AndroidBuildView | None
    android_sdks: tuple[AndroidSdkView, ...]
    native_truncated: bool = False
    sdks_truncated: bool = False


@dataclass(frozen=True)
class LinkedAssetView:
    id: UUID
    type: AssetType
    value: str
    relation: RelationKind
    last_seen: datetime


@dataclass(frozen=True)
class ExtractionStats:
    format: str | None
    sources_scanned: int
    strings_bytes: int
    truncated: bool


@dataclass(frozen=True)
class EndpointsPanel:
    linked_assets: tuple[LinkedAssetView, ...]
    external_references: tuple[str, ...]
    truncated: bool
    extraction: ExtractionStats | None = None


@dataclass(frozen=True)
class NetworkSecurityConfigView:
    config_path: str | None
    parsed: bool
    base_cleartext_permitted: bool | None
    base_trusts_user_cas: bool
    cleartext_domains: tuple[str, ...]
    user_ca_domains: tuple[str, ...]
    debug_overrides_user_cas: bool


@dataclass(frozen=True)
class AndroidComponentView:
    kind: str
    name: str
    status: str  # "launcher" | "protected" | "unprotected"
    permission: str | None
    read_permission: str | None
    write_permission: str | None
    explicit_exported: bool | None


@dataclass(frozen=True)
class AndroidDeepLinkView:
    component: str
    scheme: str | None
    host: str
    port: int | None
    auto_verify: bool


@dataclass(frozen=True)
class AndroidPanel:
    package: str | None
    version_name: str | None
    version_code: str | None
    min_sdk: int | None
    target_sdk: int | None
    effective_target_sdk: int | None
    debuggable: bool
    allow_backup: bool | None
    data_extraction_rules: bool
    uses_cleartext_traffic: bool | None
    nsc_ref: str | None
    nsc: NetworkSecurityConfigView | None
    dangerous_permissions: tuple[str, ...]
    normal_permissions: tuple[str, ...]
    permissions_truncated: bool
    exported_components: tuple[AndroidComponentView, ...]
    exported_components_truncated: bool
    deep_links: tuple[AndroidDeepLinkView, ...]
    deep_links_truncated: bool
    details_truncated: bool = False
    cleartext_state: str = "blocked"  # "blocked" | "permitted" | "warn" | "truncated"
    cleartext_label: str = "Blocked (default)"


@dataclass(frozen=True)
class IosAtsExceptionView:
    domain: str
    includes_subdomains: bool
    allows_insecure_http: bool
    minimum_tls_version: str | None
    requires_forward_secrecy: bool


@dataclass(frozen=True)
class IosAtsView:
    present: bool
    allows_arbitrary_loads: bool
    allows_arbitrary_loads_in_web_content: bool
    allows_arbitrary_loads_for_media: bool
    allows_local_networking: bool
    has_ios10_override: bool
    pre_ios10_vulnerable: bool
    exception_domains: tuple[IosAtsExceptionView, ...]
    exception_domains_truncated: bool


@dataclass(frozen=True)
class IosEntitlementsView:
    present: bool
    get_task_allow: bool
    aps_environment: str | None
    application_identifier: str | None
    team_identifier: str | None
    associated_domains: tuple[str, ...]
    keychain_access_groups: tuple[str, ...]
    application_groups: tuple[str, ...]
    keys: tuple[str, ...]


@dataclass(frozen=True)
class IosEncryptedBinaryView:
    path: str
    arch: str
    crypt_id: int


@dataclass(frozen=True)
class IosAssociatedDomainView:
    raw: str
    service: str
    host: str
    port: int | None
    wildcard: bool
    mode: str | None


@dataclass(frozen=True)
class IosFrameworkView:
    name: str
    bundle_id: str | None
    version: str | None
    path: str
    signed: bool
    encrypted: bool


@dataclass(frozen=True)
class IosPanel:
    app_bundle: str | None
    bundle_id: str | None
    bundle_name: str | None
    display_name: str | None
    executable: str | None
    version: str | None
    short_version: str | None
    min_os_version: str | None
    platform_name: str | None
    sdk_name: str | None
    device_families: tuple[str, ...]
    file_sharing_enabled: bool
    any_encrypted: bool
    encrypted_binaries: tuple[IosEncryptedBinaryView, ...]
    ats: IosAtsView | None
    entitlements: IosEntitlementsView | None
    custom_url_schemes: tuple[str, ...]
    url_schemes_truncated: bool
    queried_schemes: tuple[str, ...]
    associated_domains: tuple[IosAssociatedDomainView, ...]
    associated_domains_truncated: bool
    frameworks: tuple[IosFrameworkView, ...]
    usage_descriptions: tuple[str, ...]
    background_modes: tuple[str, ...]
    details_truncated: bool = False


@dataclass(frozen=True)
class BinaryVersionRow:
    id: UUID
    short_sha256: str
    name: str
    version: str | None
    uploaded_as: str | None
    uploaded_at: datetime
    is_current: bool
    open_findings: int
    max_severity: Severity | None


@dataclass(frozen=True)
class BinaryFinding:
    id: UUID
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    status: FindingStatus
    location: str
    details: tuple[str, ...]
    details_truncated: bool
    last_seen: datetime


@dataclass(frozen=True)
class BinaryFindingGroup:
    category: BinaryFindingCategory
    label: str
    description: str
    active_count: int
    findings: tuple[BinaryFinding, ...]


@dataclass(frozen=True)
class BinaryScan:
    id: UUID
    status: ScanStatus
    created_at: datetime
    finished_at: datetime | None
    revision: str | None


@dataclass(frozen=True)
class BinaryDetail:
    binary: BinaryRow
    hashes: BinaryHashes
    signing: SigningSummary
    hardening: HardeningMatrix
    components: ComponentsPanel
    endpoints: EndpointsPanel
    android: AndroidPanel | None
    ios: IosPanel | None
    versions: tuple[BinaryVersionRow, ...]
    groups: tuple[BinaryFindingGroup, ...]
    scans: tuple[BinaryScan, ...]
    running_scan_id: UUID | None
    has_artifact: bool
    rescan_blocked_reason: str | None
    findings_truncated: bool


def binary_finding_category(rule_id: str) -> BinaryFindingCategory:
    """Map a `binary.*` rule ID into one of the UI categories."""
    if rule_id.startswith("binary.secrets."):
        return BinaryFindingCategory.SECRETS
    if rule_id.startswith("binary.components.") or rule_id == "binary.android.vulnerable_library":
        return BinaryFindingCategory.COMPONENTS
    if rule_id.startswith(("binary.android.", "binary.ios.")):
        return BinaryFindingCategory.MOBILE
    if rule_id.startswith("binary.hardening."):
        return BinaryFindingCategory.HARDENING
    if rule_id.startswith(("binary.network.", "binary.references.")):
        return BinaryFindingCategory.NETWORK
    return BinaryFindingCategory.OTHER


def binary_exists(session: Session, org_id: UUID, binary_id: UUID) -> bool:
    """Whether `binary_id` is a root `AssetType.BINARY` owned by `org_id`."""
    return (
        session.scalar(
            scoped(Asset, org_id)
            .where(Asset.id == binary_id, Asset.type == AssetType.BINARY, Asset.parent_id.is_(None))
            .with_only_columns(Asset.id)
        )
        is not None
    )


def list_binaries(session: Session, org_id: UUID, page: int = 1) -> BinaryPage:
    """One page of the org's binary builds, newest upload first."""
    total = (
        session.scalar(
            scoped(Asset, org_id)
            .where(Asset.type == AssetType.BINARY, Asset.parent_id.is_(None))
            .with_only_columns(func.count(Asset.id))
        )
        or 0
    )
    pages = max(1, math.ceil(total / PAGE_SIZE))
    page = min(max(page, 1), pages)
    latest_upload = (
        scoped(Artifact, org_id)
        .where(Artifact.kind == ArtifactKind.BINARY)
        .with_only_columns(
            Artifact.asset_id,
            func.max(Artifact.created_at).label("uploaded_at"),
        )
        .group_by(Artifact.asset_id)
        .subquery()
    )
    order_ts = func.coalesce(latest_upload.c.uploaded_at, Asset.created_at)
    assets = session.scalars(
        scoped(Asset, org_id)
        .outerjoin(latest_upload, latest_upload.c.asset_id == Asset.id)
        .where(Asset.type == AssetType.BINARY, Asset.parent_id.is_(None))
        .order_by(order_ts.desc(), Asset.id.desc())
        .limit(PAGE_SIZE)
        .offset((page - 1) * PAGE_SIZE)
    ).all()
    contexts = _rows(session, org_id, assets)
    return BinaryPage(
        items=tuple(_binary_row(asset, context) for asset, context in contexts),
        page=page,
        pages=pages,
        total=total,
    )


def get_binary(session: Session, org_id: UUID, binary_id: UUID) -> BinaryDetail:
    """One binary with hashes, hardening matrix, mobile panels, components, and findings."""
    asset = session.scalars(
        scoped(Asset, org_id).where(
            Asset.id == binary_id, Asset.type == AssetType.BINARY, Asset.parent_id.is_(None)
        )
    ).one_or_none()
    if asset is None:
        raise AssetNotFound("Binary not found.")

    context = _rows(session, org_id, [asset], scans_limit=MAX_SCANS)[0][1]
    row = _binary_row(asset, context)
    details = asset.details if isinstance(asset.details, Mapping) else {}
    scans = context.scans
    running = next(
        (scan.id for scan in scans if scan.status in (ScanStatus.QUEUED, ScanStatus.RUNNING)), None
    )
    findings, findings_truncated = _load_binary_findings(session, org_id, asset.id)
    evidence_by_finding = _latest_evidence_by_finding(
        session, org_id, [finding.id for finding in findings]
    )
    groups = _build_groups(findings, evidence_by_finding, context.categories)
    android_panel = _build_android_panel(details)
    ios_panel = _build_ios_panel(details)
    hardening = _build_hardening_matrix(details)
    signing = _build_signing_summary(details)
    comp_findings, comp_evidence, inactive_sdk_pkgs = _load_component_findings(
        session, org_id, asset.id
    )
    components = _build_components_panel(
        details,
        comp_findings,
        comp_evidence,
        inactive_sdk_pkgs=inactive_sdk_pkgs,
    )
    endpoints = _build_endpoints_panel(session, org_id, asset.id, details)
    versions = _load_versions(session, org_id, asset)
    return BinaryDetail(
        binary=row,
        hashes=_build_hashes(asset.value, details),
        signing=signing,
        hardening=hardening,
        components=components,
        endpoints=endpoints,
        android=android_panel,
        ios=ios_panel,
        versions=versions,
        groups=groups,
        scans=scans,
        running_scan_id=running,
        has_artifact=context.has_live_artifact,
        rescan_blocked_reason=_rescan_blocked_reason(
            is_active=row.is_active, has_artifact=context.has_live_artifact
        ),
        findings_truncated=findings_truncated,
    )


@dataclass(frozen=True)
class _ArtifactMeta:
    size_bytes: int | None
    uploaded_at: datetime | None
    has_live: bool


@dataclass(frozen=True)
class _RowContext:
    open_findings: int = 0
    max_rank: int | None = None
    categories: tuple[BinaryCategoryCount, ...] = ()
    scans: tuple[BinaryScan, ...] = ()
    size_bytes: int | None = None
    uploaded_at: datetime | None = None
    has_live_artifact: bool = False


def _rows(
    session: Session,
    org_id: UUID,
    assets: Sequence[Asset],
    *,
    scans_limit: int = 1,
) -> tuple[tuple[Asset, _RowContext], ...]:
    ids = [asset.id for asset in assets]
    if not ids:
        return ()
    counts: dict[UUID, tuple[int, int | None]] = {}
    for asset_id, count, max_rank in _open_finding_stats(session, org_id, ids):
        counts[asset_id] = (count, max_rank)
    categories = _category_counts(session, org_id, ids)
    scans = _scan_map(session, org_id, ids, limit=scans_limit)
    artifacts = _artifact_map(session, org_id, ids)
    result: list[tuple[Asset, _RowContext]] = []
    for asset in assets:
        count, max_rank = counts.get(asset.id, (0, None))
        art = artifacts.get(asset.id, _ArtifactMeta(None, None, False))
        result.append(
            (
                asset,
                _RowContext(
                    open_findings=count,
                    max_rank=max_rank,
                    categories=categories.get(asset.id, ()),
                    scans=scans.get(asset.id, ()),
                    size_bytes=art.size_bytes,
                    uploaded_at=art.uploaded_at,
                    has_live_artifact=art.has_live,
                ),
            )
        )
    return tuple(result)


def _binary_row(asset: Asset, context: _RowContext) -> BinaryRow:
    details = asset.details if isinstance(asset.details, Mapping) else {}
    latest = context.scans[0] if context.scans else None
    sha256 = asset.value.removeprefix(BINARY_PREFIX)
    short_sha = sha256[:_SHORT_DIGEST]
    uploaded_as = _uploaded_as(details)
    format_key, format_label = _format_info(details)
    package_id = _package_id(details)
    name = _display_name(details, uploaded_as, package_id, short_sha)
    version = _version_label(details)
    arch_summary = _arch_summary(details, format_key)
    return BinaryRow(
        id=asset.id,
        value=asset.value,
        short_sha256=short_sha,
        name=name,
        package_id=package_id,
        uploaded_as=uploaded_as,
        format_key=format_key,
        format_label=format_label,
        version=version,
        arch_summary=arch_summary,
        size_bytes=context.size_bytes,
        uploaded_at=context.uploaded_at or asset.created_at,
        is_active=asset.is_active,
        tags=tuple(asset.tags),
        open_findings=context.open_findings,
        max_severity=severity_from_rank(context.max_rank),
        categories=context.categories,
        last_scan_id=latest.id if latest else None,
        last_scan_status=latest.status if latest else None,
        last_scan_at=(latest.finished_at or latest.created_at) if latest else None,
    )


def _open_finding_stats(
    session: Session, org_id: UUID, asset_ids: list[UUID]
) -> list[tuple[UUID, int, int | None]]:
    rows = session.execute(
        scoped(Finding, org_id)
        .where(
            Finding.asset_id.in_(asset_ids),
            Finding.status.in_(tuple(ACTIVE_STATUSES)),
            Finding.rule_id.like("binary.%"),
        )
        .with_only_columns(
            Finding.asset_id,
            func.count(Finding.id),
            func.max(_severity_rank()),
        )
        .group_by(Finding.asset_id)
    ).all()
    return [(asset_id, count, max_rank) for asset_id, count, max_rank in rows]


def _category_counts(
    session: Session, org_id: UUID, asset_ids: list[UUID]
) -> dict[UUID, tuple[BinaryCategoryCount, ...]]:
    rows = session.execute(
        scoped(Finding, org_id)
        .where(
            Finding.asset_id.in_(asset_ids),
            Finding.status.in_(tuple(ACTIVE_STATUSES)),
            Finding.rule_id.like("binary.%"),
        )
        .with_only_columns(Finding.asset_id, Finding.rule_id, func.count(Finding.id))
        .group_by(Finding.asset_id, Finding.rule_id)
    ).all()
    per_asset: dict[UUID, dict[BinaryFindingCategory, int]] = {}
    for asset_id, rule_id, count in rows:
        category = binary_finding_category(rule_id)
        bucket = per_asset.setdefault(asset_id, {})
        bucket[category] = bucket.get(category, 0) + count
    return {
        asset_id: tuple(
            BinaryCategoryCount(cat, BINARY_CATEGORY_INFO[cat].label, bucket[cat])
            for cat in BINARY_CATEGORY_ORDER
            if bucket.get(cat)
        )
        for asset_id, bucket in per_asset.items()
    }


def _scan_map(
    session: Session, org_id: UUID, asset_ids: list[UUID], *, limit: int
) -> dict[UUID, tuple[BinaryScan, ...]]:
    ranked = (
        scoped(Scan, org_id)
        .with_only_columns(
            Scan.root_asset_id,
            Scan.id,
            Scan.status,
            Scan.created_at,
            Scan.finished_at,
            Scan.stats,
            func.row_number()
            .over(
                partition_by=Scan.root_asset_id,
                order_by=(Scan.created_at.desc(), Scan.id.desc()),
            )
            .label("rank"),
        )
        .where(Scan.root_asset_id.in_(asset_ids))
        .subquery()
    )
    rows = session.execute(
        select(ranked).where(ranked.c.rank <= limit).order_by(ranked.c.root_asset_id, ranked.c.rank)
    ).all()
    scans: dict[UUID, list[BinaryScan]] = {}
    for row in rows:
        stats = row.stats if isinstance(row.stats, dict) else {}
        rev = _text(stats.get("revision"), _SHA256_LEN)
        scans.setdefault(row.root_asset_id, []).append(
            BinaryScan(
                id=row.id,
                status=row.status,
                created_at=row.created_at,
                finished_at=row.finished_at,
                revision=rev,
            )
        )
    return {asset_id: tuple(items) for asset_id, items in scans.items()}


def _artifact_map(
    session: Session, org_id: UUID, asset_ids: list[UUID]
) -> dict[UUID, _ArtifactMeta]:
    ranked = (
        scoped(Artifact, org_id)
        .where(Artifact.asset_id.in_(asset_ids), Artifact.kind == ArtifactKind.BINARY)
        .with_only_columns(
            Artifact.asset_id,
            Artifact.size_bytes,
            Artifact.created_at,
            func.row_number()
            .over(
                partition_by=Artifact.asset_id,
                order_by=(Artifact.created_at.desc(), Artifact.id.desc()),
            )
            .label("rank"),
        )
        .subquery()
    )
    latest_rows = session.execute(select(ranked).where(ranked.c.rank == 1)).all()
    live_ids = set(
        session.scalars(
            scoped(Artifact, org_id)
            .where(
                Artifact.asset_id.in_(asset_ids),
                Artifact.kind == ArtifactKind.BINARY,
                Artifact.deleted_at.is_(None),
            )
            .with_only_columns(Artifact.asset_id)
            .distinct()
        ).all()
    )
    result: dict[UUID, _ArtifactMeta] = {}
    for row in latest_rows:
        result[row.asset_id] = _ArtifactMeta(
            size_bytes=row.size_bytes,
            uploaded_at=row.created_at,
            has_live=row.asset_id in live_ids,
        )
    for asset_id in live_ids:
        result.setdefault(asset_id, _ArtifactMeta(None, None, True))
    return result


def _load_binary_findings(
    session: Session, org_id: UUID, asset_id: UUID
) -> tuple[list[Finding], bool]:
    findings = list(
        session.scalars(
            scoped(Finding, org_id)
            .where(Finding.asset_id == asset_id, Finding.rule_id.like("binary.%"))
            .order_by(
                Finding.status.not_in(tuple(ACTIVE_STATUSES)),
                _severity_rank().desc(),
                Finding.last_seen.desc(),
                Finding.id,
            )
            .limit(MAX_FINDINGS)
        ).all()
    )
    total = (
        session.scalar(
            scoped(Finding, org_id)
            .where(Finding.asset_id == asset_id, Finding.rule_id.like("binary.%"))
            .with_only_columns(func.count(Finding.id))
        )
        or 0
    )
    return findings, total > len(findings)


_COMPONENT_RULES = (
    "binary.components.known_vulnerable",
    "binary.android.vulnerable_library",
)


def _load_component_findings(
    session: Session, org_id: UUID, asset_id: UUID
) -> tuple[list[Finding], dict[UUID, Mapping[str, Any]], set[str]]:
    """Load component/SDK vulnerability findings independently of the capped display list."""
    all_rows = list(
        session.scalars(
            scoped(Finding, org_id)
            .where(Finding.asset_id == asset_id, Finding.rule_id.in_(_COMPONENT_RULES))
            .order_by(
                Finding.status.not_in(tuple(ACTIVE_STATUSES)),
                _severity_rank().desc(),
                Finding.last_seen.desc(),
                Finding.id,
            )
        ).all()
    )
    evidence = _latest_evidence_by_finding(session, org_id, [f.id for f in all_rows])
    active: list[Finding] = []
    inactive_sdk_pkgs: set[str] = set()
    for finding in all_rows:
        if finding.status in ACTIVE_STATUSES:
            active.append(finding)
        elif finding.rule_id == "binary.android.vulnerable_library":
            ev = evidence.get(finding.id) or {}
            pkg = _text(ev.get("package"), MAX_TEXT_LENGTH)
            if pkg:
                inactive_sdk_pkgs.add(pkg)
    return active, evidence, inactive_sdk_pkgs


def _latest_evidence_by_finding(
    session: Session, org_id: UUID, finding_ids: Sequence[UUID]
) -> dict[UUID, Mapping[str, Any]]:
    if not finding_ids:
        return {}
    ranked = (
        scoped(Evidence, org_id)
        .with_only_columns(
            Evidence.finding_id,
            Evidence.data,
            func.row_number()
            .over(
                partition_by=Evidence.finding_id,
                order_by=(Evidence.captured_at.desc(), Evidence.id.desc()),
            )
            .label("rank"),
        )
        .where(Evidence.finding_id.in_(list(finding_ids)))
        .subquery()
    )
    rows = session.execute(
        select(ranked.c.finding_id, ranked.c.data).where(ranked.c.rank == 1)
    ).all()
    return {finding_id: data for finding_id, data in rows if isinstance(data, Mapping)}


def _build_groups(
    findings: Sequence[Finding],
    evidence_by_finding: Mapping[UUID, Mapping[str, Any]],
    active_counts: tuple[BinaryCategoryCount, ...],
) -> tuple[BinaryFindingGroup, ...]:
    counts = {item.category: item.count for item in active_counts}
    grouped: dict[BinaryFindingCategory, list[BinaryFinding]] = {}
    for finding in findings:
        category = binary_finding_category(finding.rule_id)
        lines, truncated = _format_evidence_lines(
            finding.rule_id, evidence_by_finding.get(finding.id)
        )
        grouped.setdefault(category, []).append(
            BinaryFinding(
                id=finding.id,
                rule_id=finding.rule_id,
                title=finding.title,
                severity=finding.severity,
                confidence=finding.confidence,
                status=finding.status,
                location=finding.location,
                details=lines,
                details_truncated=truncated,
                last_seen=finding.last_seen,
            )
        )
    return tuple(
        BinaryFindingGroup(
            category=cat,
            label=BINARY_CATEGORY_INFO[cat].label,
            description=BINARY_CATEGORY_INFO[cat].description,
            active_count=counts.get(cat, 0),
            findings=tuple(grouped.get(cat, ())),
        )
        for cat in BINARY_CATEGORY_ORDER
        if grouped.get(cat) or counts.get(cat)
    )


def _format_evidence_lines(
    rule_id: str, data: Mapping[str, Any] | None
) -> tuple[tuple[str, ...], bool]:
    if data is None:
        return (), False
    if rule_id.startswith("binary.secrets."):
        return _secret_evidence_lines(data)
    if rule_id == "binary.components.known_vulnerable":
        return _cve_evidence_lines(data)
    if rule_id == "binary.android.vulnerable_library":
        return _advisory_evidence_lines(data)
    return _generic_evidence_lines(data)


def _secret_evidence_lines(data: Mapping[str, Any]) -> tuple[tuple[str, ...], bool]:
    lines: list[str] = []
    preview = _text(data.get("preview"), MAX_TEXT_LENGTH)
    raw_occ = data.get("occurrences")
    if isinstance(raw_occ, list):
        for item in raw_occ[:MAX_OCCURRENCES]:
            if not isinstance(item, Mapping):
                continue
            source = _text(item.get("source"), MAX_TEXT_LENGTH)
            encoding = _text(item.get("encoding"), 32)
            if source is not None:
                suffix = f" ({encoding})" if encoding else ""
                lines.append(f"{source}{suffix}")
    if preview and not lines:
        lines.append(preview)
    elif preview and lines:
        lines.insert(0, f"Preview: {preview}")
    truncated = data.get("occurrences_truncated") is True or (
        isinstance(raw_occ, list) and len(raw_occ) > MAX_OCCURRENCES
    )
    return tuple(lines), truncated


def _cve_evidence_lines(data: Mapping[str, Any]) -> tuple[tuple[str, ...], bool]:
    lines: list[str] = []
    product = _text(data.get("product"), MAX_TEXT_LENGTH)
    version = _text(data.get("version"), MAX_TEXT_LENGTH)
    total = _int(data.get("total_cves"))
    kev = _int(data.get("kev_count")) or 0
    if product:
        parts = [f"{product} {version}" if version else product]
        if total is not None:
            parts.append(f"{total} CVE{'s' if total != 1 else ''}")
        if kev:
            parts.append(f"{kev} in CISA KEV")
        lines.append(" · ".join(parts))
    raw_cves = data.get("cves")
    if isinstance(raw_cves, list):
        for item in raw_cves[:MAX_OCCURRENCES]:
            if not isinstance(item, Mapping):
                continue
            cve_id = _text(item.get("cve_id"), 64)
            if cve_id is None:
                continue
            cvss = _float(item.get("cvss"))
            if cvss is None:
                cvss = _float(item.get("max_cvss"))
            suffix = f" (CVSS {cvss:.1f})" if cvss is not None else ""
            if item.get("in_kev") is True:
                suffix += " [KEV]"
            lines.append(f"{cve_id}{suffix}")
    truncated = data.get("cves_truncated") is True or (
        isinstance(raw_cves, list) and len(raw_cves) > MAX_OCCURRENCES
    )
    return tuple(lines), truncated


def _advisory_evidence_lines(data: Mapping[str, Any]) -> tuple[tuple[str, ...], bool]:
    lines: list[str] = []
    pkg = _text(data.get("package"), MAX_TEXT_LENGTH)
    version = _text(data.get("version"), MAX_TEXT_LENGTH)
    total = _int(data.get("total_advisories"))
    kev = _int(data.get("kev_count")) or 0
    if pkg:
        parts = [f"{pkg} {version}" if version else pkg]
        if total is not None:
            parts.append(f"{total} advisor{'y' if total == 1 else 'ies'}")
        if kev:
            parts.append(f"{kev} in CISA KEV")
        lines.append(" · ".join(parts))
    raw_adv = data.get("advisories")
    if isinstance(raw_adv, list):
        for item in raw_adv[:MAX_OCCURRENCES]:
            if not isinstance(item, Mapping):
                continue
            adv_id = _text(item.get("id"), 64)
            if adv_id is None:
                continue
            cvss = _float(item.get("cvss"))
            suffix = f" (CVSS {cvss:.1f})" if cvss is not None else ""
            if item.get("in_kev") is True:
                suffix += " [KEV]"
            lines.append(f"{adv_id}{suffix}")
    truncated = data.get("advisories_truncated") is True or (
        isinstance(raw_adv, list) and len(raw_adv) > MAX_OCCURRENCES
    )
    return tuple(lines), truncated


def _generic_evidence_lines(data: Mapping[str, Any]) -> tuple[tuple[str, ...], bool]:
    truncated = data.get("truncated") is True
    for key in ("hosts", "endpoints", "permissions", "schemes", "unsafe_rpath"):
        values = data.get(key)
        if isinstance(values, list):
            items = _str_tuple(values, MAX_OCCURRENCES, MAX_TEXT_LENGTH)
            return items, truncated or len(values) > MAX_OCCURRENCES
    raw_enc = data.get("encrypted_binaries")
    if isinstance(raw_enc, list):
        lines: list[str] = []
        for item in raw_enc[:MAX_OCCURRENCES]:
            if isinstance(item, Mapping):
                path = _text(item.get("path"), MAX_TEXT_LENGTH)
                arch = _text(item.get("arch"), 64)
                crypt_id = _int(item.get("crypt_id"))
                if path:
                    lines.append(f"{path} ({arch or 'unknown'}, cryptid={crypt_id})")
        return tuple(lines), truncated or len(raw_enc) > MAX_OCCURRENCES
    return (), truncated


def _build_hashes(asset_value: str, details: Mapping[str, Any]) -> BinaryHashes:
    fallback_sha256 = asset_value.removeprefix(BINARY_PREFIX)
    raw = details.get("hashes")
    if not isinstance(raw, Mapping):
        return BinaryHashes(sha256=fallback_sha256)
    return BinaryHashes(
        sha256=_hex_text(raw.get("sha256"), _SHA256_LEN) or fallback_sha256,
        sha1=_hex_text(raw.get("sha1"), _SHA1_LEN),
        md5=_hex_text(raw.get("md5"), _MD5_LEN),
    )


def _format_info(details: Mapping[str, Any]) -> tuple[str | None, str]:
    binary = details.get("binary")
    fmt = _text(binary.get("format"), 32) if isinstance(binary, Mapping) else None
    if fmt in _FORMAT_LABELS:
        return fmt, _FORMAT_LABELS[fmt]
    if isinstance(details.get("android"), Mapping):
        return "apk", _FORMAT_LABELS["apk"]
    if isinstance(details.get("ios"), Mapping):
        return "ipa", _FORMAT_LABELS["ipa"]
    upload = details.get("upload")
    hint = _text(upload.get("format_hint"), 32) if isinstance(upload, Mapping) else None
    if hint in _HINT_LABELS:
        return hint, _HINT_LABELS[hint]
    return None, "Unknown"


def _package_id(details: Mapping[str, Any]) -> str | None:
    android = details.get("android")
    if isinstance(android, Mapping) and (pkg := _text(android.get("package"), MAX_TEXT_LENGTH)):
        return pkg
    ios = details.get("ios")
    if isinstance(ios, Mapping) and (bid := _text(ios.get("bundle_id"), MAX_TEXT_LENGTH)):
        return bid
    return None


def _display_name(
    details: Mapping[str, Any],
    uploaded_as: str | None,
    package_id: str | None,
    short_sha: str,
) -> str:
    ios = details.get("ios")
    if isinstance(ios, Mapping):
        for key in ("display_name", "bundle_name", "bundle_id"):
            val = _text(ios.get(key), MAX_TEXT_LENGTH)
            if val is not None:
                return val
    if package_id is not None:
        return package_id
    if uploaded_as is not None:
        return uploaded_as
    return f"{BINARY_PREFIX}{short_sha}"


def _version_label(details: Mapping[str, Any]) -> str | None:
    android = details.get("android")
    if isinstance(android, Mapping):
        v_name = _text(android.get("version_name"), 128)
        v_code = _text(android.get("version_code"), 64)
        if v_name and v_code:
            return f"{v_name} ({v_code})"
        return v_name or v_code
    ios = details.get("ios")
    if isinstance(ios, Mapping):
        short_v = _text(ios.get("short_version"), 64)
        build_v = _text(ios.get("version"), 64)
        if short_v and build_v and short_v != build_v:
            return f"{short_v} ({build_v})"
        return short_v or build_v
    binary = details.get("binary")
    if isinstance(binary, Mapping):
        slices = binary.get("slices")
        if isinstance(slices, list) and len(slices) == 1 and isinstance(slices[0], Mapping):
            return _text(slices[0].get("soname"), MAX_TEXT_LENGTH)
    return None


def _arch_summary(details: Mapping[str, Any], format_key: str | None) -> str:
    binary = details.get("binary")
    slices = binary.get("slices") if isinstance(binary, Mapping) else None
    if not isinstance(slices, list) or not slices:
        if format_key == "apk":
            return "DEX (no native libs)"
        if format_key == "ipa":
            return "No Mach-O slices"
        return "—"
    if format_key == "apk":
        abis = sorted(
            {abi for sl in slices if isinstance(sl, Mapping) and (abi := _text(sl.get("abi"), 64))}
        )
        return ", ".join(abis) if abis else "ELF"
    if len(slices) == 1 and isinstance(slices[0], Mapping):
        arch = _text(slices[0].get("arch"), 64) or "unknown"
        bitness = _int(slices[0].get("bitness"))
        return f"{arch} ({bitness}-bit)" if bitness else arch
    arches = sorted(
        {arch for sl in slices if isinstance(sl, Mapping) and (arch := _text(sl.get("arch"), 64))}
    )
    return ", ".join(arches) if arches else f"{len(slices)} slices"


def _build_signing_summary(details: Mapping[str, Any]) -> SigningSummary:
    top_format = _format_info(details)[0]
    android = details.get("android")
    if isinstance(android, Mapping):
        if isinstance(android.get("signing"), Mapping):
            return _android_signing_summary(android["signing"])
        label = (
            "Details truncated" if android.get("details_truncated") is True else "Not analyzed yet"
        )
        return SigningSummary(signed=None, status_label=label)
    if top_format == "apk":
        return SigningSummary(signed=None, status_label="Not analyzed yet")
    ios = details.get("ios")
    if isinstance(ios, Mapping):
        return _ios_signing_summary(details, ios)
    if top_format == "elf":
        return SigningSummary(signed=None, status_label="Not applicable (ELF)")
    return _native_signing_summary(details)


def _android_signing_summary(signing: Mapping[str, Any]) -> SigningSummary:
    signed = _bool(signing.get("signed"))
    schemes = _str_tuple(signing.get("schemes"), 8, 16)
    certs = _parse_certs(signing.get("certificates"))
    has_debug = any(cert.is_debug for cert in certs)
    if not signed:
        label = "Unsigned"
    elif has_debug:
        label = "Signed (debug / test key)"
    elif schemes == ("v1",):
        label = "Signed (v1 JAR only)"
    else:
        label = "Signed"
    return SigningSummary(
        signed=signed,
        status_label=label,
        schemes=schemes,
        has_debug_cert=has_debug,
        certificates=certs,
    )


def _ios_signing_summary(details: Mapping[str, Any], ios: Mapping[str, Any]) -> SigningSummary:
    mp = ios.get("mobileprovision") if isinstance(ios.get("mobileprovision"), Mapping) else None
    binary = details.get("binary")
    slices = binary.get("slices") if isinstance(binary, Mapping) else None
    slice_signed = [
        bool(sl.get("signed"))
        for sl in (slices if isinstance(slices, list) else [])
        if isinstance(sl, Mapping)
    ]
    signed: bool | None = all(slice_signed) if slice_signed else None
    if signed is True:
        label = "All slices signed"
    elif signed is False and any(slice_signed):
        label = "Partially signed"
    elif signed is False:
        label = "Unsigned"
    else:
        label = "Unknown"
    if mp is None:
        return SigningSummary(signed=signed, status_label=label)
    return SigningSummary(
        signed=signed,
        status_label=label,
        profile_name=_text(mp.get("name"), MAX_TEXT_LENGTH),
        profile_type=_text(mp.get("profile_type"), 64),
        team_name=_text(mp.get("team_name"), MAX_TEXT_LENGTH),
        team_ids=_str_tuple(mp.get("team_identifiers"), 16, 64),
        expiration_date=_text(mp.get("expiration_date"), 64),
        provisions_all_devices=mp.get("provisions_all_devices") is True,
        provisioned_devices_count=_int(mp.get("provisioned_devices_count")) or 0,
        certificates=_parse_certs(mp.get("developer_certificates")),
    )


def _native_signing_summary(details: Mapping[str, Any]) -> SigningSummary:
    binary = details.get("binary")
    slices = binary.get("slices") if isinstance(binary, Mapping) else None
    if isinstance(slices, list) and slices:
        flags = [
            bool(sl.get("signed"))
            for sl in slices
            if isinstance(sl, Mapping) and sl.get("format") != "elf"
        ]
        if flags:
            if all(flags):
                return SigningSummary(signed=True, status_label="Signed")
            if any(flags):
                return SigningSummary(signed=False, status_label="Partially signed")
            return SigningSummary(signed=False, status_label="Unsigned")
    return SigningSummary(signed=None, status_label="Not analyzed yet")


def _parse_certs(raw: Any) -> tuple[CertificateView, ...]:
    if not isinstance(raw, list):
        return ()
    certs: list[CertificateView] = []
    for item in raw[:16]:
        if not isinstance(item, Mapping):
            continue
        sha = _hex_text(item.get("sha256"), _SHA256_LEN)
        if sha is None:
            continue
        certs.append(
            CertificateView(
                sha256=sha,
                subject=_text(item.get("subject"), MAX_LONG_TEXT) or "—",
                issuer=_text(item.get("issuer"), MAX_LONG_TEXT) or "—",
                not_before=_text(item.get("not_before"), 64),
                not_after=_text(item.get("not_after"), 64),
                self_signed=item.get("self_signed") is True,
                is_debug=item.get("is_debug") is True,
            )
        )
    return tuple(certs)


_ELF_COLUMNS = (
    ("pie", "PIE"),
    ("nx", "NX"),
    ("relro", "RELRO"),
    ("stack_canary", "Stack canary"),
    ("fortify", "FORTIFY"),
    ("rpath", "RPATH"),
)
_PE_COLUMNS = (
    ("dynamic_base", "ASLR"),
    ("high_entropy_va", "High-Entropy VA"),
    ("nx_compat", "DEP / NX"),
    ("cfg", "CFG"),
    ("signed", "Authenticode"),
)
_MACHO_COLUMNS = (
    ("pie", "PIE"),
    ("signed", "Signature"),
    ("hardened_runtime", "Hardened Runtime"),
    ("get_task_allow", "get-task-allow"),
)
_IPA_COLUMNS = (
    ("pie", "PIE"),
    ("signed", "Signature"),
    ("crypt_id", "FairPlay DRM"),
)


def _matrix_columns(top_format: str | None) -> tuple[tuple[str, str], ...]:
    if top_format in {"elf", "apk"}:
        return _ELF_COLUMNS
    if top_format == "pe":
        return _PE_COLUMNS
    if top_format == "ipa":
        return _IPA_COLUMNS
    return _MACHO_COLUMNS


def _empty_matrix_reason(top_format: str | None, *, truncated: bool) -> str:
    if top_format == "apk":
        return "No native lib/*/*.so libraries were bundled in this APK."
    if top_format == "ipa":
        return "No Mach-O executables or frameworks were parsed in this IPA."
    if truncated:
        return "Slice details exceeded the observation size limit."
    return "No native slices were reported."


def _build_hardening_matrix(details: Mapping[str, Any]) -> HardeningMatrix:
    binary = details.get("binary")
    if not isinstance(binary, Mapping):
        return HardeningMatrix(
            columns=(), rows=(), empty_reason="Hardening data appears after analysis finishes."
        )
    top_format = _text(binary.get("format"), 32)
    truncated = binary.get("truncated") is True
    raw_slices = binary.get("slices")
    if not isinstance(raw_slices, list) or not raw_slices:
        return HardeningMatrix(
            columns=(),
            rows=(),
            empty_reason=_empty_matrix_reason(top_format, truncated=truncated),
            truncated=truncated,
        )

    columns = _matrix_columns(top_format)
    rows = tuple(
        _slice_hardening_row(top_format, sl)
        for sl in raw_slices[:MAX_SLICES]
        if isinstance(sl, Mapping)
    )
    return HardeningMatrix(columns=columns, rows=rows, truncated=truncated)


def _slice_hardening_row(top_format: str | None, sl: Mapping[str, Any]) -> SliceHardeningRow:
    sl_format = _text(sl.get("format"), 32) or "unknown"
    index = _int(sl.get("index")) or 0
    bitness = _int(sl.get("bitness")) or 0
    file_type = _text(sl.get("file_type"), 64) or "unknown"
    path = _text(sl.get("path"), MAX_TEXT_LENGTH)
    raw_libs = sl.get("libraries")
    raw_hardening = sl.get("hardening")
    hardening: Mapping[str, Any] = raw_hardening if isinstance(raw_hardening, Mapping) else {}
    if path:
        target_label = path
    elif top_format == "macho_fat":
        target_label = f"Slice {index}"
    else:
        target_label = "Main binary"
    return SliceHardeningRow(
        target_label=target_label,
        format=sl_format,
        abi=_text(sl.get("abi"), 64),
        arch=_text(sl.get("arch"), 64) or "unknown",
        bitness=bitness,
        file_type=file_type,
        stripped=sl.get("stripped") is True,
        soname=_text(sl.get("soname"), MAX_TEXT_LENGTH),
        libraries_count=len(raw_libs) if isinstance(raw_libs, list) else 0,
        libraries_truncated=sl.get("libraries_truncated") is True,
        libraries_sample=_str_tuple(raw_libs, MAX_LIBRARIES_SAMPLE, MAX_TEXT_LENGTH),
        cells=_hardening_cells(top_format or sl_format, sl_format, file_type, bitness, hardening),
    )


def _hardening_cells(
    top_format: str,
    sl_format: str,
    file_type: str,
    bitness: int,
    h: Mapping[str, Any],
) -> tuple[HardeningCell, ...]:
    if sl_format == "elf":
        return _elf_cells(file_type, h)
    if sl_format == "pe":
        return _pe_cells(bitness, h)
    if top_format == "ipa":
        return _ipa_cells(file_type, h)
    return _macho_cells(file_type, h)


def _bool_cell(key: str, label: str, val: Any, *, na_when_none: bool = True) -> HardeningCell:
    if val is True:
        return HardeningCell(key, label, "pass", "Pass")
    if val is False:
        return HardeningCell(key, label, "fail", "Missing")
    if na_when_none:
        return HardeningCell(key, label, "na", "N/A")
    return HardeningCell(key, label, "info", "Unknown")


def _elf_cells(file_type: str, h: Mapping[str, Any]) -> tuple[HardeningCell, ...]:
    is_exec = file_type == "executable"
    pie = (
        _bool_cell("pie", "PIE", h.get("pie"))
        if is_exec
        else HardeningCell("pie", "PIE", "na", "N/A")
    )
    nx = _bool_cell("nx", "NX", h.get("nx"))
    raw_relro = h.get("relro")
    if raw_relro == "full":
        relro = HardeningCell("relro", "RELRO", "pass", "Full")
    elif raw_relro == "partial":
        relro = HardeningCell("relro", "RELRO", "partial", "Partial")
    elif raw_relro == "none":
        relro = HardeningCell("relro", "RELRO", "fail", "None")
    else:
        relro = HardeningCell("relro", "RELRO", "na", "N/A")
    canary = _bool_cell("stack_canary", "Stack canary", h.get("stack_canary"))
    fortify = _bool_cell("fortify", "FORTIFY", h.get("fortify"))
    unsafe = h.get("unsafe_rpath")
    rpath = (
        HardeningCell("rpath", "RPATH", "fail", f"Unsafe ({len(unsafe)})")
        if isinstance(unsafe, list) and unsafe
        else HardeningCell("rpath", "RPATH", "pass", "Clean")
    )
    return (pie, nx, relro, canary, fortify, rpath)


def _pe_cells(bitness: int, h: Mapping[str, Any]) -> tuple[HardeningCell, ...]:
    high_entropy = (
        _bool_cell("high_entropy_va", "High-Entropy VA", h.get("high_entropy_va"))
        if bitness == 64  # noqa: PLR2004
        else HardeningCell("high_entropy_va", "High-Entropy VA", "na", "N/A")
    )
    return (
        _bool_cell("dynamic_base", "ASLR", h.get("dynamic_base")),
        high_entropy,
        _bool_cell("nx_compat", "DEP / NX", h.get("nx_compat")),
        _bool_cell("cfg", "CFG", h.get("cfg")),
        _bool_cell("signed", "Authenticode", h.get("signed")),
    )


def _macho_cells(file_type: str, h: Mapping[str, Any]) -> tuple[HardeningCell, ...]:
    pie = (
        _bool_cell("pie", "PIE", h.get("pie"))
        if file_type == "executable"
        else HardeningCell("pie", "PIE", "na", "N/A")
    )
    signed = _bool_cell("signed", "Signature", h.get("signed"))
    hr = _bool_cell("hardened_runtime", "Hardened Runtime", h.get("hardened_runtime"))
    gta_val = h.get("get_task_allow")
    if gta_val is True:
        gta = HardeningCell("get_task_allow", "get-task-allow", "fail", "Enabled")
    elif gta_val is False:
        gta = HardeningCell("get_task_allow", "get-task-allow", "pass", "Disabled")
    else:
        gta = HardeningCell("get_task_allow", "get-task-allow", "na", "N/A")
    return (pie, signed, hr, gta)


def _ipa_cells(file_type: str, h: Mapping[str, Any]) -> tuple[HardeningCell, ...]:
    pie = (
        _bool_cell("pie", "PIE", h.get("pie"))
        if file_type == "executable"
        else HardeningCell("pie", "PIE", "na", "N/A")
    )
    signed = _bool_cell("signed", "Signature", h.get("signed"))
    crypt_id = _int(h.get("crypt_id")) or 0
    fairplay = (
        HardeningCell("crypt_id", "FairPlay DRM", "info", f"Encrypted ({crypt_id})")
        if crypt_id != 0
        else HardeningCell("crypt_id", "FairPlay DRM", "pass", "Unencrypted")
    )
    return (pie, signed, fairplay)


def _build_components_panel(
    details: Mapping[str, Any],
    findings: Sequence[Finding],
    evidence_by_finding: Mapping[UUID, Mapping[str, Any]],
    *,
    inactive_sdk_pkgs: set[str] | None = None,
) -> ComponentsPanel:
    versioned_comp, unversioned_comp, sdk_findings = _index_component_findings(
        findings, evidence_by_finding
    )
    raw_binary = details.get("binary")
    binary: Mapping[str, Any] = raw_binary if isinstance(raw_binary, Mapping) else {}
    native_items = _native_component_views(
        details.get("components"), versioned_comp, unversioned_comp
    )
    summary_view, build_view, sdk_items, sdks_truncated = _android_sdk_section(
        details.get("android_sdks"), sdk_findings, inactive_sdk_pkgs or set()
    )
    return ComponentsPanel(
        native_components=native_items,
        android_sdks_summary=summary_view,
        android_build=build_view,
        android_sdks=sdk_items,
        native_truncated=binary.get("components_truncated") is True,
        sdks_truncated=sdks_truncated,
    )


def _index_component_findings(
    findings: Sequence[Finding],
    evidence_by_finding: Mapping[UUID, Mapping[str, Any]],
) -> tuple[
    dict[tuple[str, str], tuple[Finding, Mapping[str, Any]]],
    dict[str, tuple[Finding, Mapping[str, Any]]],
    dict[str, tuple[Finding, Mapping[str, Any]]],
]:
    versioned_comp: dict[tuple[str, str], tuple[Finding, Mapping[str, Any]]] = {}
    unversioned_comp: dict[str, tuple[Finding, Mapping[str, Any]]] = {}
    sdk_findings: dict[str, tuple[Finding, Mapping[str, Any]]] = {}
    for finding in findings:
        if finding.status not in ACTIVE_STATUSES:
            continue
        ev = evidence_by_finding.get(finding.id) or {}
        if finding.rule_id == "binary.components.known_vulnerable":
            product = _text(ev.get("product"), MAX_TEXT_LENGTH)
            if product:
                key = product.casefold()
                versions = _extract_evidence_versions(ev)
                if versions:
                    for ver in versions:
                        versioned_comp.setdefault((key, ver), (finding, ev))
                else:
                    unversioned_comp.setdefault(key, (finding, ev))
        elif finding.rule_id == "binary.android.vulnerable_library":
            pkg = _text(ev.get("package"), MAX_TEXT_LENGTH)
            if pkg:
                sdk_findings.setdefault(pkg, (finding, ev))
    return versioned_comp, unversioned_comp, sdk_findings


def _extract_evidence_versions(ev: Mapping[str, Any]) -> tuple[str, ...]:
    raw_versions = ev.get("versions")
    if isinstance(raw_versions, list):
        parsed = _str_tuple(raw_versions, MAX_ITEMS, 64)
        if parsed:
            return parsed
    single = _text(ev.get("version"), MAX_TEXT_LENGTH)
    if single:
        parts = tuple(part.strip() for part in single.split(",") if part.strip())
        if parts:
            return parts
    return ()


def _native_component_views(
    raw_native: Any,
    versioned_comp: Mapping[tuple[str, str], tuple[Finding, Mapping[str, Any]]],
    unversioned_comp: Mapping[str, tuple[Finding, Mapping[str, Any]]],
) -> tuple[NativeComponentView, ...]:
    if not isinstance(raw_native, list):
        return ()
    items: list[NativeComponentView] = []
    for item in raw_native[:MAX_ITEMS]:
        if not isinstance(item, Mapping):
            continue
        name = _text(item.get("name"), MAX_TEXT_LENGTH)
        if name is None:
            continue
        version = _text(item.get("version"), 64)
        match = None
        if version is not None:
            key = name.casefold()
            match = versioned_comp.get((key, version)) or unversioned_comp.get(key)
        base = {
            "name": name,
            "version": version,
            "source": _text(item.get("source"), 64) or "unknown",
            "evidence": _text(item.get("evidence"), MAX_TEXT_LENGTH) or "—",
        }
        if match is not None:
            finding, ev = match
            items.append(
                NativeComponentView(
                    **base,
                    cve_count=_int(ev.get("total_cves")) or 0,
                    kev_count=_int(ev.get("kev_count")) or 0,
                    max_cvss=_float(ev.get("max_cvss")),
                    severity=finding.severity,
                    finding_id=finding.id,
                )
            )
        else:
            items.append(NativeComponentView(**base))
    return tuple(items)


def _android_sdk_section(
    raw_android_sdks: Any,
    sdk_findings: Mapping[str, tuple[Finding, Mapping[str, Any]]],
    inactive_sdk_pkgs: set[str],
) -> tuple[AndroidSdkSummaryView | None, AndroidBuildView | None, tuple[AndroidSdkView, ...], bool]:
    if not isinstance(raw_android_sdks, Mapping):
        return None, None, (), False
    summary_view = _android_sdk_summary(
        raw_android_sdks.get("summary"), raw_android_sdks.get("osv_snapshot")
    )
    build_view = _android_build_view(raw_android_sdks.get("build_metadata"))
    sdks_truncated = raw_android_sdks.get("sdks_truncated") is True
    sdk_items = _android_sdk_views(raw_android_sdks.get("sdks"), sdk_findings, inactive_sdk_pkgs)
    return summary_view, build_view, sdk_items, sdks_truncated


def _android_sdk_summary(raw_summary: Any, raw_snapshot: Any) -> AndroidSdkSummaryView | None:
    if not isinstance(raw_summary, Mapping):
        return None
    snapshot = raw_snapshot if isinstance(raw_snapshot, Mapping) else {}
    return AndroidSdkSummaryView(
        total_sdks=_int(raw_summary.get("total_sdks")) or 0,
        versioned_sdks=_int(raw_summary.get("versioned_sdks")) or 0,
        vulnerable_sdks=_int(raw_summary.get("vulnerable_sdks")) or 0,
        tracker_count=_int(raw_summary.get("tracker_count")) or 0,
        tracker_categories=_str_tuple(raw_summary.get("tracker_categories"), 16, 64),
        snapshot_id=_text(snapshot.get("snapshot_id"), 64),
        snapshot_synced_at=_text(snapshot.get("synced_at"), 64),
    )


def _android_build_view(raw_build: Any) -> AndroidBuildView | None:
    if not isinstance(raw_build, Mapping):
        return None
    build = AndroidBuildView(
        agp_version=_text(raw_build.get("agp_version"), 64),
        build_system=_text(raw_build.get("build_system"), 64),
        build_system_version=_text(raw_build.get("build_system_version"), 64),
        kotlin_version=_text(raw_build.get("kotlin_version"), 64),
    )
    if any(
        (
            build.agp_version,
            build.build_system,
            build.build_system_version,
            build.kotlin_version,
        )
    ):
        return build
    return None


def _android_sdk_views(
    raw_sdks: Any,
    sdk_findings: Mapping[str, tuple[Finding, Mapping[str, Any]]],
    inactive_sdk_pkgs: set[str],
) -> tuple[AndroidSdkView, ...]:
    if not isinstance(raw_sdks, list):
        return ()
    items: list[AndroidSdkView] = []
    for item in raw_sdks[:MAX_ITEMS]:
        if not isinstance(item, Mapping):
            continue
        sdk_name = _text(item.get("name"), MAX_TEXT_LENGTH)
        if sdk_name is None:
            continue
        pkg = _text(item.get("package"), MAX_TEXT_LENGTH)
        match = sdk_findings.get(pkg) if pkg else None
        if match is not None:
            finding, ev = match
            items.append(
                AndroidSdkView(
                    name=sdk_name,
                    package=pkg,
                    versions=_str_tuple(item.get("versions"), 8, 64),
                    category=_text(item.get("category"), 64) or "library",
                    is_tracker=item.get("is_tracker") is True,
                    sources=_str_tuple(item.get("sources"), 8, 64),
                    vulnerable=True,
                    advisory_count=_int(ev.get("total_advisories")) or 0,
                    kev_count=_int(ev.get("kev_count")) or 0,
                    max_cvss=_float(ev.get("max_cvss")),
                    fixed_versions=_str_tuple(ev.get("fixed_versions"), 5, 64),
                    severity=finding.severity,
                    finding_id=finding.id,
                )
            )
        else:
            vulnerable = (
                False if (pkg and pkg in inactive_sdk_pkgs) else (item.get("vulnerable") is True)
            )
            items.append(
                AndroidSdkView(
                    name=sdk_name,
                    package=pkg,
                    versions=_str_tuple(item.get("versions"), 8, 64),
                    category=_text(item.get("category"), 64) or "library",
                    is_tracker=item.get("is_tracker") is True,
                    sources=_str_tuple(item.get("sources"), 8, 64),
                    vulnerable=vulnerable,
                )
            )
    return tuple(items)


def _build_endpoints_panel(
    session: Session, org_id: UUID, asset_id: UUID, details: Mapping[str, Any]
) -> EndpointsPanel:
    peer = aliased(Asset)
    rows = session.execute(
        scoped(AssetRelation, org_id)
        .join(peer, (peer.id == AssetRelation.to_asset_id) & (peer.org_id == org_id))
        .where(
            AssetRelation.from_asset_id == asset_id,
            AssetRelation.kind == RelationKind.REFERENCES,
        )
        .with_only_columns(
            peer.id,
            peer.type,
            peer.value,
            AssetRelation.kind,
            AssetRelation.last_seen,
        )
        .order_by(peer.type, peer.value)
        .limit(MAX_ITEMS)
    ).all()
    linked = tuple(
        LinkedAssetView(
            id=row.id, type=row.type, value=row.value, relation=row.kind, last_seen=row.last_seen
        )
        for row in rows
    )
    raw_refs = details.get("static_references")
    info_only: tuple[str, ...] = ()
    truncated = False
    if isinstance(raw_refs, Mapping):
        info_only = _str_tuple(raw_refs.get("info_only"), MAX_ITEMS, MAX_LONG_TEXT)
        truncated = raw_refs.get("truncated") is True
    raw_secrets = details.get("secrets_scan")
    extraction: ExtractionStats | None = None
    if isinstance(raw_secrets, Mapping):
        extraction = ExtractionStats(
            format=_text(raw_secrets.get("format"), 32),
            sources_scanned=_int(raw_secrets.get("sources_scanned")) or 0,
            strings_bytes=_int(raw_secrets.get("strings_bytes")) or 0,
            truncated=raw_secrets.get("truncated") is True,
        )
    return EndpointsPanel(
        linked_assets=linked,
        external_references=info_only,
        truncated=truncated,
        extraction=extraction,
    )


def _android_nsc_view(raw_nsc: Any) -> NetworkSecurityConfigView | None:
    if not isinstance(raw_nsc, Mapping):
        return None
    return NetworkSecurityConfigView(
        config_path=_text(raw_nsc.get("config_path"), MAX_TEXT_LENGTH),
        parsed=raw_nsc.get("parsed") is True,
        base_cleartext_permitted=_bool(raw_nsc.get("base_cleartext_permitted")),
        base_trusts_user_cas=raw_nsc.get("base_trusts_user_cas") is True,
        cleartext_domains=_str_tuple(raw_nsc.get("cleartext_domains"), 50, MAX_TEXT_LENGTH),
        user_ca_domains=_str_tuple(raw_nsc.get("user_ca_domains"), 50, MAX_TEXT_LENGTH),
        debug_overrides_user_cas=raw_nsc.get("debug_overrides_user_cas") is True,
    )


def _android_exported_views(raw_comp: Any) -> tuple[AndroidComponentView, ...]:
    if not isinstance(raw_comp, list):
        return ()
    exported: list[AndroidComponentView] = []
    for item in raw_comp[:MAX_ITEMS]:
        if not isinstance(item, Mapping):
            continue
        name = _text(item.get("name"), MAX_TEXT_LENGTH)
        kind = _text(item.get("kind"), 32)
        if name is None or kind is None:
            continue
        if item.get("is_launcher") is True:
            status = "launcher"
        elif item.get("protected") is True:
            status = "protected"
        else:
            status = "unprotected"
        exported.append(
            AndroidComponentView(
                kind=kind,
                name=name,
                status=status,
                permission=_text(item.get("permission"), MAX_TEXT_LENGTH),
                read_permission=_text(item.get("read_permission"), MAX_TEXT_LENGTH),
                write_permission=_text(item.get("write_permission"), MAX_TEXT_LENGTH),
                explicit_exported=_bool(item.get("explicit_exported")),
            )
        )
    return tuple(exported)


def _android_deep_link_views(raw_links: Any) -> tuple[AndroidDeepLinkView, ...]:
    if not isinstance(raw_links, list):
        return ()
    deep_links: list[AndroidDeepLinkView] = []
    for item in raw_links[:MAX_ITEMS]:
        if not isinstance(item, Mapping):
            continue
        comp = _text(item.get("component"), MAX_TEXT_LENGTH)
        host = _text(item.get("host"), MAX_TEXT_LENGTH)
        if comp is None or host is None:
            continue
        deep_links.append(
            AndroidDeepLinkView(
                component=comp,
                scheme=_text(item.get("scheme"), 64),
                host=host,
                port=_int(item.get("port")),
                auto_verify=item.get("auto_verify") is True,
            )
        )
    return tuple(deep_links)


_CLEARTEXT_DEFAULT_MIN_TARGET_SDK = 28


def _is_android_loopback_domain(domain: str) -> bool:
    norm = domain.strip().lower().removeprefix("*.")
    if norm in {"localhost", "10.0.2.2"} or norm.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(norm).is_loopback
    except ValueError:
        return False


def _android_cleartext_status(
    *,
    details_truncated: bool,
    nsc: NetworkSecurityConfigView | None,
    uses_cleartext_traffic: bool | None,
    effective_target_sdk: int | None,
) -> tuple[str, str]:
    """Mirror `binary-android`'s `_evaluate_cleartext()` rules for summary display."""
    if details_truncated:
        return "truncated", "Details truncated"
    under_28 = (
        effective_target_sdk is not None
        and effective_target_sdk < _CLEARTEXT_DEFAULT_MIN_TARGET_SDK
    )
    if nsc is not None and nsc.parsed:
        return _nsc_cleartext_status(nsc, under_28=under_28)
    if uses_cleartext_traffic is False:
        return "blocked", "Blocked"
    if uses_cleartext_traffic is True:
        return "permitted", "Permitted"
    if under_28:
        return "warn", "Permitted (API < 28)"
    return "blocked", "Blocked (default)"


def _nsc_cleartext_status(nsc: NetworkSecurityConfigView, *, under_28: bool) -> tuple[str, str]:
    non_loopback = [dom for dom in nsc.cleartext_domains if not _is_android_loopback_domain(dom)]
    if nsc.base_cleartext_permitted is True:
        return "permitted", "Permitted (NSC)"
    if non_loopback:
        return "permitted", "Domain exceptions (NSC)"
    if nsc.base_cleartext_permitted is False:
        return "blocked", "Blocked (NSC)"
    if under_28:
        return "warn", "Permitted (NSC default, API < 28)"
    return "blocked", "Blocked (NSC default)"


def _build_android_panel(details: Mapping[str, Any]) -> AndroidPanel | None:
    raw = details.get("android")
    if not isinstance(raw, Mapping):
        return None
    dangerous = _str_tuple(raw.get("dangerous_permissions"), 200, MAX_TEXT_LENGTH)
    dangerous_set = set(dangerous)
    all_perms = _str_tuple(raw.get("permissions"), 200, MAX_TEXT_LENGTH)
    normal = tuple(perm for perm in all_perms if perm not in dangerous_set)
    effective_target_sdk = _int(raw.get("effective_target_sdk"))
    uses_cleartext_traffic = _bool(raw.get("uses_cleartext_traffic"))
    nsc = _android_nsc_view(raw.get("network_security_config"))
    details_truncated = raw.get("details_truncated") is True
    cleartext_state, cleartext_label = _android_cleartext_status(
        details_truncated=details_truncated,
        nsc=nsc,
        uses_cleartext_traffic=uses_cleartext_traffic,
        effective_target_sdk=effective_target_sdk,
    )

    return AndroidPanel(
        package=_text(raw.get("package"), MAX_TEXT_LENGTH),
        version_name=_text(raw.get("version_name"), 128),
        version_code=_text(raw.get("version_code"), 64),
        min_sdk=_int(raw.get("min_sdk")),
        target_sdk=_int(raw.get("target_sdk")),
        effective_target_sdk=effective_target_sdk,
        debuggable=raw.get("debuggable") is True,
        allow_backup=_bool(raw.get("allow_backup")),
        data_extraction_rules=raw.get("data_extraction_rules") is True,
        uses_cleartext_traffic=uses_cleartext_traffic,
        nsc_ref=_text(raw.get("network_security_config_ref"), MAX_TEXT_LENGTH),
        nsc=nsc,
        dangerous_permissions=dangerous,
        normal_permissions=normal,
        permissions_truncated=raw.get("permissions_truncated") is True,
        exported_components=_android_exported_views(raw.get("exported_components")),
        exported_components_truncated=raw.get("exported_components_truncated") is True,
        deep_links=_android_deep_link_views(raw.get("deep_links")),
        deep_links_truncated=raw.get("deep_links_truncated") is True,
        details_truncated=details_truncated,
        cleartext_state=cleartext_state,
        cleartext_label=cleartext_label,
    )


def _ios_ats_view(raw_ats: Any, min_os_version: str | None) -> IosAtsView | None:
    if not isinstance(raw_ats, Mapping):
        return None
    has_override = bool(
        raw_ats.get("has_fine_grained_override")
        or raw_ats.get("allows_local_networking")
        or raw_ats.get("allows_arbitrary_loads_in_web_content")
        or raw_ats.get("allows_arbitrary_loads_for_media")
    )
    major = min_os_version.strip().split(".", 1)[0] if min_os_version else ""
    pre_ios10 = major.isdigit() and int(major) < _IOS_ATS_OVERRIDE_MIN_MAJOR
    exceptions: list[IosAtsExceptionView] = []
    raw_exc = raw_ats.get("exception_domains")
    if isinstance(raw_exc, list):
        for entry in raw_exc[:50]:
            if not isinstance(entry, Mapping):
                continue
            domain = _text(entry.get("domain"), MAX_TEXT_LENGTH)
            if domain is None:
                continue
            exceptions.append(
                IosAtsExceptionView(
                    domain=domain,
                    includes_subdomains=entry.get("includes_subdomains") is True,
                    allows_insecure_http=entry.get("allows_insecure_http") is True,
                    minimum_tls_version=_text(entry.get("minimum_tls_version"), 32),
                    requires_forward_secrecy=entry.get("requires_forward_secrecy") is not False,
                )
            )
    return IosAtsView(
        present=raw_ats.get("present") is True,
        allows_arbitrary_loads=raw_ats.get("allows_arbitrary_loads") is True,
        allows_arbitrary_loads_in_web_content=(
            raw_ats.get("allows_arbitrary_loads_in_web_content") is True
        ),
        allows_arbitrary_loads_for_media=(raw_ats.get("allows_arbitrary_loads_for_media") is True),
        allows_local_networking=raw_ats.get("allows_local_networking") is True,
        has_ios10_override=has_override,
        pre_ios10_vulnerable=raw_ats.get("allows_arbitrary_loads") is True and pre_ios10,
        exception_domains=tuple(exceptions),
        exception_domains_truncated=raw_ats.get("exception_domains_truncated") is True,
    )


def _ios_entitlements_view(raw_ent: Any, raw_mp: Any = None) -> IosEntitlementsView | None:
    mp_gta = isinstance(raw_mp, Mapping) and raw_mp.get("get_task_allow") is True
    if not isinstance(raw_ent, Mapping):
        if not mp_gta:
            return None
        return IosEntitlementsView(
            present=False,
            get_task_allow=True,
            aps_environment=None,
            application_identifier=None,
            team_identifier=None,
            associated_domains=(),
            keychain_access_groups=(),
            application_groups=(),
            keys=(),
        )
    explicit_gta = _bool(raw_ent.get("explicit_get_task_allow"))
    effective_gta = (raw_ent.get("get_task_allow") is True) or (
        explicit_gta is not False and mp_gta
    )
    return IosEntitlementsView(
        present=raw_ent.get("present") is True,
        get_task_allow=effective_gta,
        aps_environment=_text(raw_ent.get("aps_environment"), 64),
        application_identifier=_text(raw_ent.get("application_identifier"), MAX_TEXT_LENGTH),
        team_identifier=_text(raw_ent.get("team_identifier"), 64),
        associated_domains=_str_tuple(raw_ent.get("associated_domains"), 100, MAX_TEXT_LENGTH),
        keychain_access_groups=_str_tuple(
            raw_ent.get("keychain_access_groups"), 50, MAX_TEXT_LENGTH
        ),
        application_groups=_str_tuple(raw_ent.get("application_groups"), 50, MAX_TEXT_LENGTH),
        keys=_str_tuple(raw_ent.get("keys"), 100, MAX_TEXT_LENGTH),
    )


def _ios_encryption_view(raw_enc: Any) -> tuple[bool, tuple[IosEncryptedBinaryView, ...]]:
    if not isinstance(raw_enc, Mapping):
        return False, ()
    any_encrypted = raw_enc.get("any_encrypted") is True
    encrypted_bins: list[IosEncryptedBinaryView] = []
    raw_bins = raw_enc.get("encrypted_binaries")
    if isinstance(raw_bins, list):
        for entry in raw_bins[:64]:
            if not isinstance(entry, Mapping):
                continue
            path = _text(entry.get("path"), MAX_TEXT_LENGTH)
            if path is None:
                continue
            encrypted_bins.append(
                IosEncryptedBinaryView(
                    path=path,
                    arch=_text(entry.get("arch"), 64) or "unknown",
                    crypt_id=_int(entry.get("crypt_id")) or 0,
                )
            )
    return any_encrypted, tuple(encrypted_bins)


def _ios_associated_domains(raw_assoc: Any) -> tuple[IosAssociatedDomainView, ...]:
    if not isinstance(raw_assoc, list):
        return ()
    assoc_domains: list[IosAssociatedDomainView] = []
    for entry in raw_assoc[:100]:
        if not isinstance(entry, Mapping):
            continue
        raw_val = _text(entry.get("raw"), MAX_TEXT_LENGTH)
        host = _text(entry.get("host"), MAX_TEXT_LENGTH)
        if raw_val is None or host is None:
            continue
        assoc_domains.append(
            IosAssociatedDomainView(
                raw=raw_val,
                service=_text(entry.get("service"), 64) or "unknown",
                host=host,
                port=_int(entry.get("port")),
                wildcard=entry.get("wildcard") is True,
                mode=_text(entry.get("mode"), 32),
            )
        )
    return tuple(assoc_domains)


def _ios_frameworks(raw_fw: Any) -> tuple[IosFrameworkView, ...]:
    if not isinstance(raw_fw, list):
        return ()
    frameworks: list[IosFrameworkView] = []
    for entry in raw_fw[:64]:
        if not isinstance(entry, Mapping):
            continue
        name = _text(entry.get("name"), 128)
        path = _text(entry.get("path"), MAX_TEXT_LENGTH)
        if name is None or path is None:
            continue
        frameworks.append(
            IosFrameworkView(
                name=name,
                bundle_id=_text(entry.get("bundle_id"), MAX_TEXT_LENGTH),
                version=_text(entry.get("short_version"), 64) or _text(entry.get("version"), 64),
                path=path,
                signed=entry.get("signed") is True,
                encrypted=entry.get("encrypted") is True,
            )
        )
    return tuple(frameworks)


def _build_ios_panel(details: Mapping[str, Any]) -> IosPanel | None:
    raw = details.get("ios")
    if not isinstance(raw, Mapping):
        return None
    min_os_version = _text(raw.get("min_os_version"), 64)
    any_encrypted, encrypted_bins = _ios_encryption_view(raw.get("encryption"))

    return IosPanel(
        app_bundle=_text(raw.get("app_bundle"), MAX_TEXT_LENGTH),
        bundle_id=_text(raw.get("bundle_id"), MAX_TEXT_LENGTH),
        bundle_name=_text(raw.get("bundle_name"), MAX_TEXT_LENGTH),
        display_name=_text(raw.get("display_name"), MAX_TEXT_LENGTH),
        executable=_text(raw.get("executable"), MAX_TEXT_LENGTH),
        version=_text(raw.get("version"), 64),
        short_version=_text(raw.get("short_version"), 64),
        min_os_version=min_os_version,
        platform_name=_text(raw.get("platform_name"), 64),
        sdk_name=_text(raw.get("sdk_name"), 64),
        device_families=_str_tuple(raw.get("device_families"), 16, 64),
        file_sharing_enabled=raw.get("file_sharing_enabled") is True,
        any_encrypted=any_encrypted or raw.get("encrypted") is True,
        encrypted_binaries=encrypted_bins,
        ats=_ios_ats_view(raw.get("ats"), min_os_version),
        entitlements=_ios_entitlements_view(raw.get("entitlements"), raw.get("mobileprovision")),
        custom_url_schemes=_str_tuple(raw.get("custom_url_schemes"), 100, 64),
        url_schemes_truncated=raw.get("url_schemes_truncated") is True,
        queried_schemes=_str_tuple(raw.get("queried_schemes"), 100, 64),
        associated_domains=_ios_associated_domains(raw.get("associated_domains")),
        associated_domains_truncated=raw.get("associated_domains_truncated") is True,
        frameworks=_ios_frameworks(raw.get("frameworks")),
        usage_descriptions=_str_tuple(raw.get("usage_descriptions"), 100, MAX_TEXT_LENGTH),
        background_modes=_str_tuple(raw.get("background_modes"), 32, 64),
        details_truncated=raw.get("details_truncated") is True,
    )


def _load_versions(session: Session, org_id: UUID, current: Asset) -> tuple[BinaryVersionRow, ...]:
    """Resolve app version lineage via explicit `previous_asset_id` links and package/bundle ID."""
    related = _collect_version_assets(session, org_id, current)
    if len(related) <= 1:
        return ()
    return _build_version_rows(session, org_id, current.id, list(related.values()))


def _collect_version_assets(session: Session, org_id: UUID, current: Asset) -> dict[UUID, Asset]:
    related: dict[UUID, Asset] = {current.id: current}
    details = current.details if isinstance(current.details, Mapping) else {}
    android_pkg = _nested_text(details, "android", "package")
    ios_bundle = _nested_text(details, "ios", "bundle_id")

    match_clauses: list[ColumnElement[bool]] = []
    if android_pkg:
        match_clauses.append(Asset.details["android"]["package"].astext == android_pkg)
    if ios_bundle:
        match_clauses.append(Asset.details["ios"]["bundle_id"].astext == ios_bundle)
    if match_clauses:
        for asset in session.scalars(
            scoped(Asset, org_id)
            .where(Asset.type == AssetType.BINARY, Asset.parent_id.is_(None), or_(*match_clauses))
            .order_by(Asset.created_at.desc(), Asset.id.desc())
            .limit(MAX_VERSIONS)
        ).all():
            related[asset.id] = asset

    frontier: set[UUID] = set(related)
    visited: set[UUID] = set(related)
    while frontier and len(related) < MAX_VERSIONS:
        prev_ids = _parse_prev_asset_ids(related, frontier, visited)
        found = _fetch_adjacent_versions(
            session,
            org_id,
            frontier,
            prev_ids,
            visited=visited,
            remaining=MAX_VERSIONS - len(related),
        )
        visited.update(prev_ids)
        next_frontier: set[UUID] = set()
        for asset in found:
            if asset.id not in related and len(related) < MAX_VERSIONS:
                related[asset.id] = asset
                next_frontier.add(asset.id)
                visited.add(asset.id)
        frontier = next_frontier
    return related


def _parse_prev_asset_ids(
    related: Mapping[UUID, Asset], frontier: set[UUID], visited: set[UUID]
) -> set[UUID]:
    prev_ids: set[UUID] = set()
    for aid in frontier:
        prev_raw = _nested_text(related[aid].details, "upload", "previous_asset_id")
        if not prev_raw:
            continue
        try:
            prev_uuid = UUID(prev_raw)
        except ValueError:
            continue
        if prev_uuid not in visited:
            prev_ids.add(prev_uuid)
    return prev_ids


def _fetch_adjacent_versions(
    session: Session,
    org_id: UUID,
    frontier: set[UUID],
    prev_ids: set[UUID],
    *,
    visited: set[UUID],
    remaining: int,
) -> list[Asset]:
    found: list[Asset] = []
    if prev_ids:
        found.extend(
            session.scalars(
                scoped(Asset, org_id)
                .where(
                    Asset.type == AssetType.BINARY,
                    Asset.parent_id.is_(None),
                    Asset.id.in_(list(prev_ids)),
                )
                .order_by(Asset.created_at.desc(), Asset.id.desc())
                .limit(remaining)
            ).all()
        )
    if len(found) < remaining:
        frontier_strs = [str(aid) for aid in frontier]
        stmt = scoped(Asset, org_id).where(
            Asset.type == AssetType.BINARY,
            Asset.parent_id.is_(None),
            Asset.details["upload"]["previous_asset_id"].astext.in_(frontier_strs),
        )
        if visited:
            stmt = stmt.where(Asset.id.notin_(list(visited)))
        found.extend(
            session.scalars(
                stmt.order_by(Asset.created_at.desc(), Asset.id.desc()).limit(
                    remaining - len(found)
                )
            ).all()
        )
    return found


def _build_version_rows(
    session: Session, org_id: UUID, current_id: UUID, assets: Sequence[Asset]
) -> tuple[BinaryVersionRow, ...]:
    ids = [asset.id for asset in assets]
    counts = {aid: (c, r) for aid, c, r in _open_finding_stats(session, org_id, ids)}
    artifacts = _artifact_map(session, org_id, ids)
    rows: list[BinaryVersionRow] = []
    for asset in assets:
        d = asset.details if isinstance(asset.details, Mapping) else {}
        short_sha = asset.value.removeprefix(BINARY_PREFIX)[:_SHORT_DIGEST]
        uploaded_as = _uploaded_as(d)
        pkg = _package_id(d)
        count, max_rank = counts.get(asset.id, (0, None))
        art = artifacts.get(asset.id)
        rows.append(
            BinaryVersionRow(
                id=asset.id,
                short_sha256=short_sha,
                name=_display_name(d, uploaded_as, pkg, short_sha),
                version=_version_label(d),
                uploaded_as=uploaded_as,
                uploaded_at=(art.uploaded_at if art and art.uploaded_at else asset.created_at),
                is_current=asset.id == current_id,
                open_findings=count,
                max_severity=severity_from_rank(max_rank),
            )
        )
    rows.sort(key=lambda item: (item.uploaded_at, str(item.id)), reverse=True)
    return tuple(rows)


def _rescan_blocked_reason(*, is_active: bool, has_artifact: bool) -> str | None:
    if not is_active:
        return "Archived binaries are not scanned."
    if not has_artifact:
        return "No stored artifact to rescan; upload the binary again."
    return None


def _uploaded_as(details: Mapping[str, Any]) -> str | None:
    return _nested_text(details, "upload", "filename")


def _nested_text(details: Any, section: str, key: str) -> str | None:
    if not isinstance(details, Mapping):
        return None
    sub = details.get(section)
    if not isinstance(sub, Mapping):
        return None
    return _text(sub.get(key), MAX_TEXT_LENGTH)


def _text(value: Any, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned[:limit] or None


def _hex_text(value: Any, expected_len: int) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if len(cleaned) != expected_len or any(ch not in "0123456789abcdef" for ch in cleaned):
        return None
    return cleaned


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def _bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _str_tuple(raw: Any, max_items: int, max_len: int) -> tuple[str, ...]:
    if not isinstance(raw, list):
        return ()
    out: list[str] = []
    for item in raw:
        val = _text(item, max_len)
        if val is not None:
            out.append(val)
        if len(out) >= max_items:
            break
    return tuple(out)


def _severity_rank() -> ColumnElement[int]:
    return case(SEVERITY_RANK, value=Finding.severity)

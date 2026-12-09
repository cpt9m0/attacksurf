"""Read side of the repositories UI (#97): the repo list, one repo's page and its code findings.

Results are frozen dataclasses, so `web/` renders and serializes them without touching ORM rows.
Paths, titles and locations are scan-derived and untrusted: this module only shapes them, the
templates always escape them.
"""

import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from urllib.parse import quote
from uuid import UUID

from sqlalchemy import ColumnElement, case, func, select
from sqlalchemy.orm import Session

from attacksurf.domain.assets import UPLOAD_PREFIX, AssetNotFound, AssetType, is_fetched_repository
from attacksurf.domain.findings import (
    ACTIVE_STATUSES,
    SEVERITY_RANK,
    Confidence,
    FindingStatus,
    Severity,
    severity_from_rank,
)
from attacksurf.domain.scans import ScanStatus
from attacksurf.domain.verification import OwnershipState, ownership_state
from attacksurf.infra.db.models import Artifact, Asset, Evidence, Finding, Scan, Verification
from attacksurf.infra.db.tenancy import scoped
from attacksurf.services.github_app import is_repo_verified_by_installation

PAGE_SIZE = 25
MAX_FINDINGS = 200
MAX_LOCATIONS = 20
MAX_SCANS = 10
MAX_LANGUAGES = 12
MAX_MANIFEST_SKIPPED = 5
MAX_PATH_LENGTH = 512
MAX_TEXT_LENGTH = 140
_SHORT_REVISION = 12

# Forges whose blob URL is predictable from the stored `host/owner/name` value (ADR 0017: a
# fetched repo value is never a URL, so the link is rebuilt here, never taken from scan data).
_FORGE_BLOB_BASE = {
    "github.com": "https://github.com/{owner}/{name}/blob/{revision}",
    "gitlab.com": "https://gitlab.com/{owner}/{name}/-/blob/{revision}",
}
_COMMIT_REVISION = re.compile(r"^[0-9a-f]{7,40}$")
_SNAPSHOT_REVISION = re.compile(r"^[0-9a-f]{64}$")


class FindingCategory(StrEnum):
    """The code finding families #93/#94/#95 add; the UI groups by this, not by rule."""

    SECRETS = "secrets"
    DEPENDENCIES = "dependencies"
    SAST = "sast"
    CICD = "cicd"
    OTHER = "other"


@dataclass(frozen=True)
class CategoryInfo:
    label: str
    description: str


# Fixed render order: credentials first, then dependency risk, code, deployment configuration.
CATEGORY_ORDER = (
    FindingCategory.SECRETS,
    FindingCategory.DEPENDENCIES,
    FindingCategory.SAST,
    FindingCategory.CICD,
    FindingCategory.OTHER,
)
CATEGORY_INFO = {
    FindingCategory.SECRETS: CategoryInfo(
        "Secrets", "Credentials committed to the repository; rotate them, then remove them."
    ),
    FindingCategory.DEPENDENCIES: CategoryInfo(
        "Vulnerable dependencies", "Known vulnerable versions declared in lockfiles and manifests."
    ),
    FindingCategory.SAST: CategoryInfo(
        "Code patterns", "Code that commonly becomes an exploitable bug when it reaches users."
    ),
    FindingCategory.CICD: CategoryInfo(
        "CI/CD & infrastructure", "Unsafe workflow and deployment configuration."
    ),
    FindingCategory.OTHER: CategoryInfo(
        "Other code findings", "Code findings that don't fit another group."
    ),
}
# `code.<family>.<rule>`; the families are the contract later scanners register under.
_FAMILIES = {
    "secrets": FindingCategory.SECRETS,
    "deps": FindingCategory.DEPENDENCIES,
    "sast": FindingCategory.SAST,
    "ci": FindingCategory.CICD,
    "docker": FindingCategory.CICD,
    "iac": FindingCategory.CICD,
}


class RepoSource(StrEnum):
    UPLOAD = "upload"  # an archive the org uploaded (#87)
    GITHUB = "github"  # github.com/owner/name (#88, #90, #91)
    CLONE = "clone"  # any other fetched host (#88)


_SOURCE_LABELS = {
    RepoSource.UPLOAD: "Uploaded archive",
    RepoSource.GITHUB: "GitHub",
    RepoSource.CLONE: "Cloned URL",
}


@dataclass(frozen=True)
class Revision:
    """The snapshot or commit a scan analyzed, formatted for display."""

    kind: str  # "commit" | "snapshot" | "revision"
    label: str
    short: str
    full: str


@dataclass(frozen=True)
class CategoryCount:
    category: FindingCategory
    label: str
    count: int


@dataclass(frozen=True)
class RepoRow:
    id: UUID
    value: str
    source: RepoSource
    source_label: str
    is_active: bool
    uploaded_as: str | None
    languages: tuple[str, ...]
    tags: tuple[str, ...]
    open_findings: int
    max_severity: Severity | None
    categories: tuple[CategoryCount, ...]
    verification: OwnershipState
    last_scan_id: UUID | None
    last_scan_status: ScanStatus | None
    last_scan_at: datetime | None
    revision: Revision | None


@dataclass(frozen=True)
class RepoPage:
    items: tuple[RepoRow, ...]
    page: int
    pages: int
    total: int


@dataclass(frozen=True)
class RepoLocation:
    path: str
    line: int | None
    test_path: bool
    href: str | None  # blob URL at the scanned commit; None for uploads and unknown forges
    commit_sha: str | None = None


@dataclass(frozen=True)
class RepoFinding:
    id: UUID
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    status: FindingStatus
    suppressed: bool  # source suppression (`.gitleaksignore`), not a workflow status
    suppression_reason: str | None
    locations: tuple[RepoLocation, ...]
    locations_total: int
    locations_truncated: bool  # the scanner itself capped the list, so `locations_total` is a floor
    last_seen: datetime


@dataclass(frozen=True)
class FindingGroup:
    category: FindingCategory
    label: str
    description: str
    active_count: int
    findings: tuple[RepoFinding, ...]


@dataclass(frozen=True)
class ManifestSummary:
    format: str | None
    files: int | None
    total_bytes: int | None
    skipped: int
    skipped_sample: tuple[tuple[str, str], ...]
    scanned_at: datetime | None


@dataclass(frozen=True)
class RepoScan:
    id: UUID
    status: ScanStatus
    created_at: datetime
    finished_at: datetime | None
    revision: Revision | None
    history_scanned: bool = False


@dataclass(frozen=True)
class RepoDetail:
    repo: RepoRow
    groups: tuple[FindingGroup, ...]
    open_findings: int
    scans: tuple[RepoScan, ...]
    manifest: ManifestSummary | None
    running_scan_id: UUID | None
    has_snapshot: bool
    awaiting_pack_analysis: bool  # a fetched Git pack: the scan completed, but no analysis ran
    rescan_blocked_reason: str | None
    findings_truncated: bool  # `MAX_FINDINGS` hid part of the list; counts still cover all
    verified_by_installation: bool = False


def repo_source(value: str) -> RepoSource:
    """Where a repo asset came from, from its normalized value (ADR 0017 has no URL form)."""
    if value.startswith(UPLOAD_PREFIX):
        return RepoSource.UPLOAD
    host = value.partition("/")[0].lower()
    return RepoSource.GITHUB if host == "github.com" else RepoSource.CLONE


def finding_category(rule_id: str) -> FindingCategory:
    """Group by the `code.<family>.` prefix; anything else (or an unknown family) is "other"."""
    parts = rule_id.split(".")
    if len(parts) < 3 or parts[0] != "code":  # noqa: PLR2004 - a rule id has three parts
        return FindingCategory.OTHER
    return _FAMILIES.get(parts[1], FindingCategory.OTHER)


def repo_revision(raw: Any) -> Revision | None:
    """Format `Scan.stats["revision"]`: an archive digest today, a commit SHA for fetched repos."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    value = raw.strip()[:MAX_TEXT_LENGTH]
    if _SNAPSHOT_REVISION.fullmatch(value):
        return _revision("snapshot", "Snapshot", value)
    if _COMMIT_REVISION.fullmatch(value):
        return _revision("commit", "Commit", value)
    return _revision("revision", "Revision", value)


def _revision(kind: str, prefix: str, value: str) -> Revision:
    short = value[:_SHORT_REVISION]
    return Revision(kind, f"{prefix} {short}", short, value)


def blob_url(
    repo_value: str, revision: Revision | None, path: str, line: int | None = None
) -> str | None:
    """The forge's blob URL for `path` (and optional `line`) at the scanned commit.

    Only known forges and a real commit revision: an uploaded snapshot has no repository to link
    to, and a guess would send the reviewer to the wrong file. Every path segment is
    percent-encoded, so an occurrence path can never add a query, fragment or host.
    """
    if revision is None or revision.kind != "commit":
        return None
    if line is not None and line < 1:
        return None
    host, _, rest = repo_value.partition("/")
    segments = rest.split("/")
    if len(segments) < 2:  # noqa: PLR2004 - owner and name are both required
        return None
    template = _FORGE_BLOB_BASE.get(host.lower())
    quoted_path = _quoted_path(path)
    if template is None or quoted_path is None:
        return None
    owner = "/".join(quote(segment, safe="") for segment in segments[:-1])
    name = quote(segments[-1], safe="")
    base = template.format(owner=owner, name=name, revision=revision.full)
    if line is None:
        return f"{base}/{quoted_path}"
    return f"{base}/{quoted_path}#L{line}"


def list_repositories(session: Session, org_id: UUID, page: int = 1) -> RepoPage:
    """One page of the org's repositories, by value, with their latest scan and open findings."""
    total = (
        session.scalar(
            scoped(Asset, org_id)
            .where(Asset.type == AssetType.REPO)
            .with_only_columns(func.count(Asset.id))
        )
        or 0
    )
    pages = max(1, math.ceil(total / PAGE_SIZE))
    page = min(max(page, 1), pages)
    assets = session.scalars(
        scoped(Asset, org_id)
        .where(Asset.type == AssetType.REPO)
        .order_by(Asset.value, Asset.id)
        .limit(PAGE_SIZE)
        .offset((page - 1) * PAGE_SIZE)
    ).all()
    return RepoPage(
        items=tuple(_repo_row(asset, context) for asset, context in _rows(session, org_id, assets)),
        page=page,
        pages=pages,
        total=total,
    )


def get_repository(session: Session, org_id: UUID, repo_id: UUID) -> RepoDetail:
    """One repository with its grouped findings, manifest and scans. Raises `AssetNotFound`.

    A domain, URL or binary at this id is "not found" too: this page only exists for repos.
    """
    asset = session.scalars(
        scoped(Asset, org_id).where(Asset.id == repo_id, Asset.type == AssetType.REPO)
    ).one_or_none()
    if asset is None:
        raise AssetNotFound("Repository not found.")
    rows = _rows(session, org_id, [asset], scans_limit=MAX_SCANS)
    context = next(context for candidate, context in rows if candidate.id == asset.id)
    row = _repo_row(asset, context)
    scans = context.scans
    running = next(
        (scan.id for scan in scans if scan.status in (ScanStatus.QUEUED, ScanStatus.RUNNING)), None
    )
    has_snapshot = context.has_snapshot
    is_fetched = is_fetched_repository(asset.details)
    verified_by_installation = is_repo_verified_by_installation(session, org_id, asset.id)
    groups, truncated = _groups(
        session,
        org_id,
        asset,
        repo_value=row.value,
        revision=row.revision,
        active_counts=context.categories,
    )
    return RepoDetail(
        repo=row,
        groups=groups,
        open_findings=row.open_findings,
        scans=scans,
        manifest=_manifest(asset.details, _last_finished(scans)),
        running_scan_id=running,
        has_snapshot=has_snapshot,
        awaiting_pack_analysis=(
            is_fetched
            and bool(scans)
            and scans[0].status is ScanStatus.COMPLETED
            and not scans[0].history_scanned
        ),
        rescan_blocked_reason=_rescan_blocked_reason(
            is_active=row.is_active,
            is_fetched=is_fetched,
            has_snapshot=has_snapshot,
        ),
        findings_truncated=truncated,
        verified_by_installation=verified_by_installation,
    )


@dataclass(frozen=True)
class _RowContext:
    """Everything the batch queries learned about one repo asset."""

    open_findings: int = 0
    max_rank: int | None = None
    categories: tuple[CategoryCount, ...] = ()
    verification: OwnershipState = OwnershipState.NONE
    scans: tuple[RepoScan, ...] = ()
    has_snapshot: bool = False


def _rows(
    session: Session,
    org_id: UUID,
    assets: Sequence[Asset],
    *,
    scans_limit: int = 1,
) -> tuple[tuple[Asset, _RowContext], ...]:
    """Batch-load the findings, scans and proofs of `assets` (one query each, no N+1)."""
    ids = [asset.id for asset in assets]
    if not ids:
        return ()
    counts: dict[UUID, tuple[int, int | None]] = {}
    for asset_id, count, max_rank in _open_finding_stats(session, org_id, ids):
        counts[asset_id] = (count, max_rank)
    categories = _category_counts(session, org_id, ids)
    scans = _scan_map(session, org_id, ids, limit=scans_limit)
    proofs = _proof_map(session, org_id, ids)
    snapshots = _snapshot_ids(session, org_id, ids)
    now = datetime.now(UTC)
    result: list[tuple[Asset, _RowContext]] = []
    for asset in assets:
        count, max_rank = counts.get(asset.id, (0, None))
        proof_status, proof_expires = proofs.get(asset.id, (None, None))
        result.append(
            (
                asset,
                _RowContext(
                    open_findings=count,
                    max_rank=max_rank,
                    categories=categories.get(asset.id, ()),
                    verification=ownership_state(proof_status, proof_expires, now),
                    scans=scans.get(asset.id, ()),
                    has_snapshot=asset.id in snapshots,
                ),
            )
        )
    return tuple(result)


def _repo_row(asset: Asset, context: _RowContext) -> RepoRow:
    latest = context.scans[0] if context.scans else None
    source = repo_source(asset.value)
    return RepoRow(
        id=asset.id,
        value=asset.value,
        source=source,
        source_label=_SOURCE_LABELS[source],
        is_active=asset.is_active,
        uploaded_as=_uploaded_as(asset.details),
        languages=_languages(asset.details),
        tags=tuple(asset.tags),
        open_findings=context.open_findings,
        max_severity=severity_from_rank(context.max_rank),
        categories=context.categories,
        verification=context.verification,
        last_scan_id=latest.id if latest else None,
        last_scan_status=latest.status if latest else None,
        last_scan_at=(latest.finished_at or latest.created_at) if latest else None,
        revision=latest.revision if latest else None,
    )


def _open_finding_stats(
    session: Session, org_id: UUID, asset_ids: list[UUID]
) -> list[tuple[UUID, int, int | None]]:
    """Open *code* findings per repo: the counts the grouped sections render must add up."""
    rows = session.execute(
        scoped(Finding, org_id)
        .where(
            Finding.asset_id.in_(asset_ids),
            Finding.status.in_(tuple(ACTIVE_STATUSES)),
            Finding.rule_id.like("code.%"),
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
) -> dict[UUID, tuple[CategoryCount, ...]]:
    family = func.split_part(Finding.rule_id, ".", 2)
    rows = session.execute(
        scoped(Finding, org_id)
        .where(
            Finding.asset_id.in_(asset_ids),
            Finding.status.in_(tuple(ACTIVE_STATUSES)),
            Finding.rule_id.like("code.%"),
        )
        .with_only_columns(Finding.asset_id, family.label("family"), func.count(Finding.id))
        .group_by(Finding.asset_id, family)
    ).all()
    per_asset: dict[UUID, dict[FindingCategory, int]] = {}
    for asset_id, rule_family, count in rows:
        category = _FAMILIES.get(rule_family, FindingCategory.OTHER)
        found = per_asset.setdefault(asset_id, {})
        found[category] = found.get(category, 0) + count
    return {
        asset_id: tuple(
            CategoryCount(category, CATEGORY_INFO[category].label, found[category])
            for category in CATEGORY_ORDER
            if found.get(category)
        )
        for asset_id, found in per_asset.items()
    }


def _scan_map(
    session: Session, org_id: UUID, asset_ids: list[UUID], *, limit: int
) -> dict[UUID, tuple[RepoScan, ...]]:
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
    scans: dict[UUID, list[RepoScan]] = {}
    for row in rows:
        stats = row.stats if isinstance(row.stats, dict) else {}
        secrets = stats.get("secrets_scan")
        scans.setdefault(row.root_asset_id, []).append(
            RepoScan(
                id=row.id,
                status=row.status,
                created_at=row.created_at,
                finished_at=row.finished_at,
                revision=repo_revision(stats.get("revision")),
                history_scanned=isinstance(secrets, dict)
                and secrets.get("history_scanned") is True,
            )
        )
    return {asset_id: tuple(items) for asset_id, items in scans.items()}


def _proof_map(
    session: Session, org_id: UUID, asset_ids: list[UUID]
) -> dict[UUID, tuple[Any, Any]]:
    rows = session.execute(
        scoped(Verification, org_id)
        .where(Verification.asset_id.in_(asset_ids))
        .with_only_columns(Verification.asset_id, Verification.status, Verification.expires_at)
    ).all()
    return {asset_id: (status, expires_at) for asset_id, status, expires_at in rows}


def _snapshot_ids(session: Session, org_id: UUID, asset_ids: list[UUID]) -> set[UUID]:
    """Repos with a live stored artifact: only these can be rescanned."""
    rows = session.scalars(
        scoped(Artifact, org_id)
        .where(Artifact.asset_id.in_(asset_ids), Artifact.deleted_at.is_(None))
        .with_only_columns(Artifact.asset_id)
        .distinct()
    ).all()
    return set(rows)


def _groups(
    session: Session,
    org_id: UUID,
    asset: Asset,
    *,
    repo_value: str,
    revision: Revision | None,
    active_counts: tuple[CategoryCount, ...],
) -> tuple[tuple[FindingGroup, ...], bool]:
    """Grouped findings for the page, and whether `MAX_FINDINGS` hid some of them.

    `active_counts` comes from the database aggregate over *all* of the repo's findings, so the
    per-category "N open" stays right when the display cap truncates the list below it — and a
    category the cap cut out of the list entirely still gets its heading and count, with no
    findings under it, rather than disappearing from the page.
    """
    findings = session.scalars(
        scoped(Finding, org_id)
        .where(Finding.asset_id == asset.id, Finding.rule_id.like("code.%"))
        .order_by(
            Finding.status.not_in(tuple(ACTIVE_STATUSES)),
            _severity_rank().desc(),
            Finding.last_seen.desc(),
            Finding.id,
        )
        .limit(MAX_FINDINGS)
    ).all()
    total = (
        session.scalar(
            scoped(Finding, org_id)
            .where(Finding.asset_id == asset.id, Finding.rule_id.like("code.%"))
            .with_only_columns(func.count(Finding.id))
        )
        or 0
    )
    counts = {item.category: item.count for item in active_counts}
    locations = _locations_by_finding(session, org_id, [finding.id for finding in findings])
    grouped: dict[FindingCategory, list[RepoFinding]] = {}
    for finding in findings:
        category = finding_category(finding.rule_id)
        found = locations.get(finding.id, ((), 0, False))
        grouped.setdefault(category, []).append(
            RepoFinding(
                id=finding.id,
                rule_id=finding.rule_id,
                title=finding.title,
                severity=finding.severity,
                confidence=finding.confidence,
                status=finding.status,
                suppressed=finding.suppressed,
                suppression_reason=finding.suppression_reason,
                locations=tuple(
                    RepoLocation(
                        path,
                        line,
                        test_path,
                        blob_url(
                            repo_value, repo_revision(commit) if commit else revision, path, line
                        ),
                        commit,
                    )
                    for path, line, test_path, commit in found[0]
                ),
                locations_total=found[1],
                locations_truncated=found[2],
                last_seen=finding.last_seen,
            )
        )
    return (
        tuple(
            FindingGroup(
                category=category,
                label=CATEGORY_INFO[category].label,
                description=CATEGORY_INFO[category].description,
                active_count=counts.get(category, 0),
                findings=tuple(grouped.get(category, ())),
            )
            for category in CATEGORY_ORDER
            if grouped.get(category) or counts.get(category)
        ),
        total > len(findings),
    )


type _Occurrence = tuple[str, int | None, bool, str | None]
type _Occurrences = tuple[tuple[_Occurrence, ...], int, bool]


def _locations_by_finding(
    session: Session, org_id: UUID, finding_ids: list[UUID]
) -> dict[UUID, _Occurrences]:
    """The newest evidence of each finding, reduced to file locations.

    Each scan appends a new evidence row per finding, so the newest one is picked in the database
    (`row_number()` per finding) instead of loading every historical payload and discarding it
    here: a repeatedly rescanned repo would otherwise grow this query without bound.
    """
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
        .where(Evidence.finding_id.in_(finding_ids))
        .subquery()
    )
    rows = session.execute(
        select(ranked.c.finding_id, ranked.c.data).where(ranked.c.rank == 1)
    ).all()
    return {finding_id: _occurrences(data) for finding_id, data in rows}


def _occurrences(data: Any) -> _Occurrences:
    """Return file locations, the reported total and the scanner's truncation flag."""
    if not isinstance(data, dict):
        return (), 0, False
    raw = data.get("occurrences")
    if isinstance(raw, list):
        parsed: list[_Occurrence] = []
        for item in raw[:MAX_LOCATIONS]:
            if not isinstance(item, dict):
                continue
            path = _text(item.get("path"), MAX_PATH_LENGTH)
            line = item.get("line")
            if path is None or not isinstance(line, int) or isinstance(line, bool) or line < 1:
                continue
            raw_commit = item.get("commit_sha")
            parsed_commit = repo_revision(raw_commit)
            commit = (
                parsed_commit.full if parsed_commit and parsed_commit.kind == "commit" else None
            )
            parsed.append((path, line, item.get("test_path") is True, commit))
        total = len(raw)
        # The secret scanner caps `occurrences` at 20 per finding and sets this flag; without it
        # the page would present the capped list as complete and `locations_total` as the real
        # count.
        return tuple(parsed), total, data.get("occurrences_truncated") is True
    sources = data.get("sources")
    if isinstance(sources, list):
        parsed_sources: list[_Occurrence] = []
        for item in sources[:MAX_LOCATIONS]:
            if not isinstance(item, dict):
                continue
            path = _text(item.get("path"), MAX_PATH_LENGTH)
            if path is None:
                continue
            parsed_sources.append((path, None, False, None))
        return tuple(parsed_sources), len(sources), data.get("sources_truncated") is True
    single, total = _single_occurrence(data)
    return single, total, False


def _single_occurrence(
    data: dict[str, Any],
) -> tuple[tuple[_Occurrence, ...], int]:
    """Fallback for a scanner that reports one location per evidence record (`path` + `line`)."""
    path = _text(data.get("path"), MAX_PATH_LENGTH)
    line = data.get("line", data.get("start_line"))
    if path is None or not isinstance(line, int) or isinstance(line, bool) or line < 1:
        return (), 0
    return ((path, line, data.get("test_path") is True, None),), 1


def _manifest(details: Any, scanned_at: datetime | None) -> ManifestSummary | None:
    """What the last analysis reported about the archive (files, size, skipped entries)."""
    raw = details.get("secrets_scan") if isinstance(details, dict) else None
    if not isinstance(raw, dict):
        return None
    skipped_sample: list[tuple[str, str]] = []
    raw_sample = raw.get("skipped_sample")
    if isinstance(raw_sample, list):
        for entry in raw_sample[:MAX_MANIFEST_SKIPPED]:
            if not isinstance(entry, dict):
                continue
            path = _text(entry.get("path"), MAX_PATH_LENGTH)
            reason = _text(entry.get("reason"), MAX_TEXT_LENGTH)
            if path is not None and reason is not None:
                skipped_sample.append((path, reason))
    return ManifestSummary(
        format=_text(raw.get("format"), MAX_TEXT_LENGTH),
        files=_count(raw.get("files")),
        total_bytes=_count(raw.get("total_bytes")),
        skipped=_count(raw.get("skipped")) or 0,
        skipped_sample=tuple(skipped_sample),
        scanned_at=scanned_at,
    )


def _uploaded_as(details: Any) -> str | None:
    upload = details.get("upload") if isinstance(details, dict) else None
    name = upload.get("filename") if isinstance(upload, dict) else None
    return _text(name, MAX_TEXT_LENGTH)


def _languages(details: Any) -> tuple[str, ...]:
    """Language names a scanner recorded (`details["languages"]`), strings or `{"name": …}`."""
    raw = details.get("languages") if isinstance(details, dict) else None
    if not isinstance(raw, list):
        return ()
    names: list[str] = []
    for item in raw:
        name = _text(item.get("name") if isinstance(item, dict) else item, MAX_TEXT_LENGTH)
        if name is not None and name not in names:
            names.append(name)
        if len(names) >= MAX_LANGUAGES:
            break
    return tuple(names)


def _last_finished(scans: tuple[RepoScan, ...]) -> datetime | None:
    """When the newest completed scan finished, for the manifest card."""
    for scan in scans:
        if scan.status is ScanStatus.COMPLETED:
            return scan.finished_at or scan.created_at
    return None


def _rescan_blocked_reason(*, is_active: bool, is_fetched: bool, has_snapshot: bool) -> str | None:
    if not is_active:
        return "Archived repositories are not scanned."
    if is_fetched:
        return "Start a new fetch to scan this repository again."
    if not has_snapshot:
        return "No stored snapshot to rescan; upload the archive again."
    return None


def _severity_rank() -> ColumnElement[int]:
    return case(SEVERITY_RANK, value=Finding.severity)


def _quoted_path(path: str) -> str | None:
    """Percent-encode each segment; a path that could escape the repo is not linked at all."""
    raw = path.replace("\\", "/")
    if not raw or len(raw) > MAX_PATH_LENGTH or raw.startswith("/"):
        return None
    segments = raw.split("/")
    if any(segment in {"", ".", ".."} for segment in segments):
        return None
    return "/".join(quote(segment, safe="") for segment in segments)


def _count(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _text(value: Any, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text[:limit] or None

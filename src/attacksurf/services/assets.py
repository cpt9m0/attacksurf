"""Assets and their relations: root-domain use cases and the pipeline's building blocks.

`add_root_domain` / `archive_root_domain` are use cases and commit once. `record_asset` /
`record_relation` are building blocks: they don't commit; the use case that calls them does.
"""

import hashlib
from collections.abc import Collection, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from sqlalchemy import case, delete, func, literal, null, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, aliased

from attacksurf.domain.assets import (
    MAX_ASSET_TAGS,
    NOTABLE_TAG,
    AssetNotFound,
    AssetSource,
    AssetType,
    DomainAlreadyAdded,
    InvalidAssetValue,
    RelationKind,
    UrlAlreadyAdded,
    enclosing_root_value,
    hostname_strictly_under,
    most_specific_root,
    normalize_asset_tags,
    normalize_asset_value,
    normalize_hostname,
    strict_hostname_suffixes,
    url_hostname,
)
from attacksurf.domain.findings import (
    ACTIVE_STATUSES,
    SUPPRESSED_STATUSES,
    FindingStatus,
    finding_fingerprint,
    finding_materially_changed,
)
from attacksurf.domain.ids import uuid7
from attacksurf.domain.scanners import ALLOWED_WEB_PORTS
from attacksurf.domain.scans import ScanScheduleDefault, ScanStatus
from attacksurf.domain.scope import ScopeError, check_public_hostname
from attacksurf.domain.verification import OwnershipState, ownership_state
from attacksurf.infra import public_suffix
from attacksurf.infra.db.models import (
    Asset,
    AssetRelation,
    Evidence,
    Finding,
    FindingObservation,
    Job,
    Scan,
    Verification,
)
from attacksurf.infra.db.tenancy import scoped
from attacksurf.services.audit import audit
from attacksurf.services.scan_schedules import seed_schedule
from attacksurf.services.scans import cancel_root_scans


def add_root_domain(
    session: Session,
    org_id: UUID,
    raw: str,
    *,
    actor_id: UUID | None,
    scan_default_frequency: ScanScheduleDefault = "weekly",
) -> Asset:
    """Register a domain the org owns as a scan root, and commit.

    Accepts any name ScopeGuard would scan: registrable (`example.com`) or a subdomain the org
    controls (`eng.example.com`). Overlapping roots are allowed: an existing discovered
    subdomain with the same value is promoted in-place (or merged into a restored archived
    root), and descendants whose most-specific active root is now this domain are adopted
    (ADR 0049). Re-adding an archived root restores it; what was discovered under it stays
    inactive until a scan sees it again.
    Raises `InvalidAssetValue` for names that can't be scanned and `DomainAlreadyAdded`.
    """
    name = _scannable_hostname(raw)
    now = datetime.now(UTC)
    existing, enclosing, sub = _lock_for_root_add(session, org_id, name)

    promoted = False
    restored = existing is not None and not existing.is_active
    if existing is None and sub is not None:
        asset = _promote_subdomain_to_root(session, org_id, sub, now=now)
        promoted = True
    elif existing is not None and sub is not None:
        asset = record_asset(
            session, org_id, AssetType.DOMAIN, name, source=AssetSource.USER, seen_at=now
        )
        asset.deactivated_by_scan_id = None
        _merge_subdomain_into_root(session, org_id, sub=sub, target=asset)
        promoted = True
    else:
        asset = record_asset(
            session, org_id, AssetType.DOMAIN, name, source=AssetSource.USER, seen_at=now
        )
        if restored:
            asset.deactivated_by_scan_id = None
        session.flush()

    adopted = _adopt_overlapping_assets(session, org_id, asset)
    seed_schedule(
        session,
        org_id=org_id,
        root_asset_id=asset.id,
        default=scan_default_frequency,
        now=now,
    )
    details: dict[str, Any] = {"value": name}
    if enclosing is not None:
        details["enclosing_root"] = enclosing.value
    if promoted:
        details["promoted"] = True
    if adopted:
        details["adopted_assets"] = adopted
    audit(
        session,
        org_id,
        "asset.root_restored" if restored else "asset.root_added",
        actor_id=actor_id,
        target_type="asset",
        target_id=str(asset.id),
        details=details,
    )
    session.commit()
    return asset


def add_url_asset(
    session: Session,
    org_id: UUID,
    raw: str,
    *,
    actor_id: UUID | None,
) -> Asset:
    """Register a URL asset for web inspection, attaching a covering root domain when present."""
    normalized = normalize_asset_value(AssetType.URL, raw)
    parts = urlsplit(normalized)
    scheme = parts.scheme.lower()
    port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
    if port not in ALLOWED_WEB_PORTS:
        allowed = ", ".join(str(p) for p in sorted(ALLOWED_WEB_PORTS))
        raise InvalidAssetValue(f"Only standard web ports ({allowed}) are supported.")
    host = _scannable_hostname(parts.hostname or "")
    session.execute(
        text("SELECT pg_advisory_xact_lock_shared(:key)"),
        {"key": _root_add_lock_key(org_id)},
    )

    existing = session.scalars(
        scoped(Asset, org_id).where(Asset.type == AssetType.URL, Asset.value == normalized)
    ).one_or_none()
    if existing is not None and existing.is_active and existing.source == AssetSource.USER:
        raise UrlAlreadyAdded(f"{normalized} is already in your assets.")
    restored = existing is not None and not existing.is_active

    matched_root, root_verified = _covering_root_domain(session, org_id, host)
    asset = record_asset(
        session,
        org_id,
        AssetType.URL,
        normalized,
        source=AssetSource.USER,
        parent_id=matched_root.id if matched_root is not None else None,
    )
    audit(
        session,
        org_id,
        "asset.url_restored" if restored else "asset.url_added",
        actor_id=actor_id,
        target_type="asset",
        target_id=str(asset.id),
        details={
            "value": normalized,
            "root_id": str(matched_root.id) if matched_root is not None else None,
            "verified": root_verified,
        },
    )
    session.commit()
    return asset


_MERGE_LOCK_ATTEMPTS = 5


def _root_add_lock_key(org_id: UUID) -> int:
    """Deterministic signed 64-bit advisory lock key scoping root registrations per org."""
    digest = hashlib.blake2b(
        f"attacksurf:root_domain_add:{org_id}".encode(), digest_size=8
    ).digest()
    return int.from_bytes(digest, "big", signed=True)


def _lock_for_root_add(
    session: Session, org_id: UUID, name: str
) -> tuple[Asset | None, Asset | None, Asset | None]:
    """Lock target root, enclosing roots, and matching subdomain in `Scan -> Job -> Asset` order.

    A per-org advisory lock serializes overlapping root registrations even before root rows
    exist, preventing stale `active_roots` snapshots during adoption without locking `Org`
    (which would invert `start_scan`'s `Asset -> Org` order). When restoring an archived root
    with a rediscovered subdomain to merge, affected `Scan` and `Job` rows are locked before
    any root `Asset` lock so merging never deadlocks with a check finishing in
    `scanner_jobs.run_check` (which locks `Scan -> Job -> Asset`). If a new job appears on the
    subdomain before we hold its `FOR UPDATE` lock, roll back and retry.
    """
    for _ in range(_MERGE_LOCK_ATTEMPTS):
        session.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": _root_add_lock_key(org_id)},
        )
        locked_job_ids = _lock_merge_scans_and_jobs(session, org_id, name)
        existing, enclosing = _lock_root_and_enclosing(session, org_id, name)
        if existing is not None and existing.is_active and existing.source == AssetSource.USER:
            raise DomainAlreadyAdded(f"{name} is already in your assets.")
        sub = session.scalars(
            scoped(Asset, org_id)
            .where(Asset.type == AssetType.SUBDOMAIN, Asset.value == name)
            .with_for_update(),
            execution_options={"populate_existing": True},
        ).one_or_none()
        if existing is None or sub is None:
            return existing, enclosing, sub
        current_job_ids = set(
            session.scalars(
                scoped(Job, org_id).where(Job.asset_id == sub.id).with_only_columns(Job.id)
            ).all()
        )
        if current_job_ids <= locked_job_ids:
            return existing, enclosing, sub
        session.rollback()
    raise RuntimeError(f"Could not acquire consistent merge locks for {name}")


def _lock_merge_scans_and_jobs(session: Session, org_id: UUID, name: str) -> frozenset[UUID]:
    """Pre-lock scans and jobs that a restore-merge of `name` will touch, or return empty."""
    has_non_active_root = (
        session.scalar(
            scoped(Asset, org_id)
            .where(
                Asset.type == AssetType.DOMAIN,
                Asset.value == name,
                ~(Asset.is_active.is_(True) & (Asset.source == AssetSource.USER)),
            )
            .with_only_columns(Asset.id)
        )
        is not None
    )
    if not has_non_active_root:
        return frozenset()
    sub_id = session.scalar(
        scoped(Asset, org_id)
        .where(Asset.type == AssetType.SUBDOMAIN, Asset.value == name)
        .with_only_columns(Asset.id)
    )
    if sub_id is None:
        return frozenset()
    scan_ids = {
        scan_id
        for scan_id in session.scalars(
            scoped(Job, org_id)
            .where(Job.asset_id == sub_id, Job.scan_id.is_not(None))
            .with_only_columns(Job.scan_id)
        ).all()
        if scan_id is not None
    }
    enclosing_ids = session.scalars(
        scoped(Asset, org_id)
        .where(
            Asset.type == AssetType.DOMAIN,
            Asset.parent_id.is_(None),
            Asset.is_active.is_(True),
            Asset.value.in_(strict_hostname_suffixes(name)),
        )
        .with_only_columns(Asset.id)
    ).all()
    if enclosing_ids:
        scan_ids.update(
            session.scalars(
                scoped(Scan, org_id)
                .where(
                    Scan.root_asset_id.in_(enclosing_ids),
                    Scan.status.in_((ScanStatus.QUEUED, ScanStatus.RUNNING)),
                )
                .with_only_columns(Scan.id)
            ).all()
        )
    if scan_ids:
        session.scalars(
            scoped(Scan, org_id).where(Scan.id.in_(scan_ids)).order_by(Scan.id).with_for_update(),
            execution_options={"populate_existing": True},
        ).all()
    locked_jobs = session.scalars(
        scoped(Job, org_id).where(Job.asset_id == sub_id).order_by(Job.id).with_for_update(),
        execution_options={"populate_existing": True},
    ).all()
    return frozenset(job.id for job in locked_jobs)


def _lock_root_and_enclosing(
    session: Session, org_id: UUID, name: str
) -> tuple[Asset | None, Asset | None]:
    """Lock any existing root for `name` plus active enclosing roots in `Asset.id` order.

    Matches `archive_root_domain` and `persist_scan_output`, which lock the enclosing root
    before touching its children; restore-merge locks affected `Scan` and `Job` rows first in
    `Scan -> Job -> Asset` order via `_lock_for_root_add` (ADR 0049).
    """
    match_values = (name, *strict_hostname_suffixes(name))
    locked = session.scalars(
        scoped(Asset, org_id)
        .where(
            Asset.type == AssetType.DOMAIN,
            Asset.value.in_(match_values),
            (Asset.value == name) | (Asset.parent_id.is_(None) & Asset.is_active.is_(True)),
        )
        .order_by(Asset.id)
        .with_for_update(),
        execution_options={"populate_existing": True},
    ).all()
    by_value = {row.value: row for row in locked}
    existing = by_value.get(name)
    active_enclosing = {
        row.value: row
        for row in locked
        if row.value != name and row.parent_id is None and row.is_active
    }
    enclosing_name = enclosing_root_value(name, active_enclosing)
    return existing, active_enclosing.get(enclosing_name) if enclosing_name else None


def _promote_subdomain_to_root(
    session: Session, org_id: UUID, sub: Asset, *, now: datetime
) -> Asset:
    """Promote an existing discovered subdomain to a user root domain in-place.

    Keeping the same UUID preserves findings (and their fingerprints), evidence, observations,
    relations (other than `SUBDOMAIN_OF`), tags, details, and job history.
    """
    sub.type = AssetType.DOMAIN
    sub.source = AssetSource.USER
    sub.parent_id = None
    sub.is_active = True
    sub.deactivated_at = None
    sub.deactivated_by_scan_id = None
    sub.first_seen_scan_id = None
    sub.last_seen = max(sub.last_seen, now)
    sub.updated_at = func.now()
    session.execute(
        delete(AssetRelation).where(
            AssetRelation.org_id == org_id,
            AssetRelation.from_asset_id == sub.id,
            AssetRelation.kind == RelationKind.SUBDOMAIN_OF,
        )
    )
    session.flush()
    return sub


def _merge_subdomain_into_root(
    session: Session, org_id: UUID, *, sub: Asset, target: Asset
) -> None:
    """Merge a duplicate discovered subdomain into a restored root and delete `sub`."""
    target.first_seen = min(target.first_seen, sub.first_seen)
    target.last_seen = max(target.last_seen, sub.last_seen)
    target.deactivated_by_scan_id = None
    target.tags = _merge_tags(target.tags, sub.tags)
    target.details = _merge_details(target.details, sub.details)
    _merge_asset_relations(session, org_id, sub_id=sub.id, target_id=target.id)
    _merge_asset_findings(session, org_id, sub_id=sub.id, target_id=target.id)
    session.execute(
        update(Job).where(Job.org_id == org_id, Job.asset_id == sub.id).values(asset_id=target.id)
    )
    session.execute(
        update(Asset)
        .where(Asset.org_id == org_id, Asset.parent_id == sub.id)
        .values(parent_id=target.id)
    )
    session.delete(sub)
    session.flush()


def _merge_tags(existing_tags: Sequence[str] | None, sub_tags: Sequence[str] | None) -> list[str]:
    first = list(existing_tags or ())
    second = list(sub_tags or ())
    has_notable = NOTABLE_TAG in first or NOTABLE_TAG in second
    user_tags = list(dict.fromkeys(tag for tag in (*first, *second) if tag != NOTABLE_TAG))[
        :MAX_ASSET_TAGS
    ]
    return [*user_tags, NOTABLE_TAG] if has_notable else user_tags


def _details_observed_at(details: object) -> datetime | None:
    if not isinstance(details, dict):
        return None
    raw = details.get("observed_at")
    if not isinstance(raw, str):
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _merge_details(
    existing_details: dict[str, Any] | None, sub_details: dict[str, Any] | None
) -> dict[str, Any]:
    existing = dict(existing_details or {})
    incoming = dict(sub_details or {})
    if not incoming:
        return existing
    if not existing:
        return incoming
    existing_at = _details_observed_at(existing)
    sub_at = _details_observed_at(incoming)
    if sub_at is not None and (existing_at is None or sub_at >= existing_at):
        return {**existing, **incoming}
    return {**incoming, **existing}


def _merge_asset_relations(
    session: Session, org_id: UUID, *, sub_id: UUID, target_id: UUID
) -> None:
    relations = session.scalars(
        scoped(AssetRelation, org_id).where(
            (AssetRelation.from_asset_id == sub_id) | (AssetRelation.to_asset_id == sub_id)
        )
    ).all()
    if not relations:
        return
    rewritten: dict[tuple[UUID, UUID, RelationKind], tuple[datetime, datetime]] = {}
    for rel in relations:
        if rel.from_asset_id == sub_id and rel.kind is RelationKind.SUBDOMAIN_OF:
            continue
        new_from = target_id if rel.from_asset_id == sub_id else rel.from_asset_id
        new_to = target_id if rel.to_asset_id == sub_id else rel.to_asset_id
        if new_from == new_to:
            continue
        key = (new_from, new_to, rel.kind)
        if key in rewritten:
            first, last = rewritten[key]
            rewritten[key] = (min(first, rel.first_seen), max(last, rel.last_seen))
        else:
            rewritten[key] = (rel.first_seen, rel.last_seen)
    session.execute(
        delete(AssetRelation).where(
            AssetRelation.org_id == org_id,
            (AssetRelation.from_asset_id == sub_id) | (AssetRelation.to_asset_id == sub_id),
        )
    )
    session.flush()
    if not rewritten:
        return
    stmt = insert(AssetRelation).values(
        [
            {
                "id": uuid7(),
                "org_id": org_id,
                "from_asset_id": from_id,
                "to_asset_id": to_id,
                "kind": kind,
                "first_seen": first_seen,
                "last_seen": last_seen,
            }
            for (from_id, to_id, kind), (first_seen, last_seen) in rewritten.items()
        ]
    )
    new = stmt.excluded
    session.execute(
        stmt.on_conflict_do_update(
            index_elements=[
                AssetRelation.org_id,
                AssetRelation.from_asset_id,
                AssetRelation.to_asset_id,
                AssetRelation.kind,
            ],
            set_={
                "first_seen": func.least(AssetRelation.first_seen, new.first_seen),
                "last_seen": func.greatest(AssetRelation.last_seen, new.last_seen),
            },
        )
    )


def _merge_asset_findings(session: Session, org_id: UUID, *, sub_id: UUID, target_id: UUID) -> None:
    findings = session.scalars(scoped(Finding, org_id).where(Finding.asset_id == sub_id)).all()
    for src in findings:
        new_fp = finding_fingerprint(org_id, target_id, src.rule_id, src.location)
        dst = session.scalars(
            scoped(Finding, org_id).where(Finding.fingerprint == new_fp)
        ).one_or_none()
        if dst is None:
            src.asset_id = target_id
            src.fingerprint = new_fp
            session.flush()
            continue
        session.execute(
            update(Evidence)
            .where(Evidence.org_id == org_id, Evidence.finding_id == src.id)
            .values(finding_id=dst.id)
        )
        dst_scans = select(FindingObservation.scan_id).where(
            FindingObservation.org_id == org_id,
            FindingObservation.finding_id == dst.id,
        )
        session.execute(
            delete(FindingObservation).where(
                FindingObservation.org_id == org_id,
                FindingObservation.finding_id == src.id,
                FindingObservation.scan_id.in_(dst_scans),
            )
        )
        session.execute(
            update(FindingObservation)
            .where(
                FindingObservation.org_id == org_id,
                FindingObservation.finding_id == src.id,
            )
            .values(finding_id=dst.id)
        )
        if src.first_seen < dst.first_seen:
            dst.first_seen = src.first_seen
            dst.first_seen_scan_id = src.first_seen_scan_id
        if src.last_seen > dst.last_seen:
            reopen_suppressed = (
                dst.status in SUPPRESSED_STATUSES
                and src.status in ACTIVE_STATUSES
                and finding_materially_changed(
                    dst.severity,
                    dst.confidence,
                    dst.evidence_digest,
                    new_severity=src.severity,
                    new_confidence=src.confidence,
                    new_digest=src.evidence_digest,
                )
            )
            dst.last_seen = src.last_seen
            dst.last_seen_scan_id = src.last_seen_scan_id
            dst.severity = src.severity
            dst.confidence = src.confidence
            dst.title = src.title
            dst.description = src.description
            dst.remediation = src.remediation
            dst.references = list(src.references or ())
            dst.suppressed = src.suppressed
            dst.suppression_reason = src.suppression_reason
            if src.evidence_digest is not None:
                dst.evidence_digest = src.evidence_digest
            if src.scanner is not None:
                dst.scanner = src.scanner
            if reopen_suppressed:
                dst.status = FindingStatus.OPEN
            elif (
                dst.status is FindingStatus.FIXED
                and src.status in ACTIVE_STATUSES
                and dst.fixed_at is not None
                and dst.fixed_at < src.last_seen
            ):
                dst.status = FindingStatus.REGRESSED
                dst.fixed_at = None
        if dst.ai_triage is None and src.ai_triage is not None:
            dst.ai_triage = src.ai_triage
        session.delete(src)
        session.flush()


def _adopt_overlapping_assets(session: Session, org_id: UUID, root: Asset) -> int:
    """Re-parent subdomains and URLs whose most-specific active root is now `root`.

    Leaves assets owned by a more-specific active root untouched, preserves `is_active` and
    `deactivated_at`, and rewrites `SUBDOMAIN_OF` edges for adopted subdomains.
    """
    active_roots = set(
        session.scalars(
            scoped(Asset, org_id)
            .where(
                Asset.type == AssetType.DOMAIN,
                Asset.parent_id.is_(None),
                Asset.is_active.is_(True),
            )
            .with_only_columns(Asset.value)
        ).all()
    )
    active_roots.add(root.value)
    sub_candidates = session.scalars(
        scoped(Asset, org_id)
        .where(
            Asset.type == AssetType.SUBDOMAIN,
            Asset.parent_id.is_distinct_from(root.id),
            Asset.value.like(f"%.{_escape_like(root.value)}", escape="\\"),
        )
        .order_by(Asset.value)
        .with_for_update(),
        execution_options={"populate_existing": True},
    ).all()
    adopted_subs = [
        row
        for row in sub_candidates
        if hostname_strictly_under(row.value, root.value)
        and most_specific_root(row.value, active_roots) == root.value
    ]
    if adopted_subs:
        sub_ids = [row.id for row in adopted_subs]
        old_edges = session.scalars(
            scoped(AssetRelation, org_id).where(
                AssetRelation.from_asset_id.in_(sub_ids),
                AssetRelation.kind == RelationKind.SUBDOMAIN_OF,
            )
        ).all()
        edge_times: dict[UUID, tuple[datetime, datetime]] = {}
        for edge in old_edges:
            if edge.from_asset_id in edge_times:
                first, last = edge_times[edge.from_asset_id]
                edge_times[edge.from_asset_id] = (
                    min(first, edge.first_seen),
                    max(last, edge.last_seen),
                )
            else:
                edge_times[edge.from_asset_id] = (edge.first_seen, edge.last_seen)
        session.execute(
            delete(AssetRelation).where(
                AssetRelation.org_id == org_id,
                AssetRelation.from_asset_id.in_(sub_ids),
                AssetRelation.kind == RelationKind.SUBDOMAIN_OF,
                AssetRelation.to_asset_id != root.id,
            )
        )
        for row in adopted_subs:
            row.parent_id = root.id
        session.flush()
        stmt = insert(AssetRelation).values(
            [
                {
                    "id": uuid7(),
                    "org_id": org_id,
                    "from_asset_id": row.id,
                    "to_asset_id": root.id,
                    "kind": RelationKind.SUBDOMAIN_OF,
                    "first_seen": edge_times.get(row.id, (row.first_seen, row.last_seen))[0],
                    "last_seen": edge_times.get(row.id, (row.first_seen, row.last_seen))[1],
                }
                for row in adopted_subs
            ]
        )
        new = stmt.excluded
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=[
                    AssetRelation.org_id,
                    AssetRelation.from_asset_id,
                    AssetRelation.to_asset_id,
                    AssetRelation.kind,
                ],
                set_={
                    "first_seen": func.least(AssetRelation.first_seen, new.first_seen),
                    "last_seen": func.greatest(AssetRelation.last_seen, new.last_seen),
                },
            )
        )

    url_candidates = session.scalars(
        scoped(Asset, org_id)
        .where(
            Asset.type == AssetType.URL,
            Asset.parent_id.is_distinct_from(root.id),
        )
        .order_by(Asset.value)
        .with_for_update(),
        execution_options={"populate_existing": True},
    ).all()
    adopted_urls = 0
    for row in url_candidates:
        if row.parent_id is None and not row.is_active:
            continue
        host = url_hostname(row.value)
        if host is not None and most_specific_root(host, active_roots) == root.value:
            row.parent_id = root.id
            adopted_urls += 1
    return len(adopted_subs) + adopted_urls


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _covering_root_domain(session: Session, org_id: UUID, host: str) -> tuple[Asset | None, bool]:
    """Return the most-specific active root domain covering `host` and its verification state."""
    roots = session.scalars(
        scoped(Asset, org_id).where(
            Asset.type == AssetType.DOMAIN,
            Asset.parent_id.is_(None),
            Asset.is_active.is_(True),
        )
    ).all()
    by_value = {root.value: root for root in roots}
    best_value = most_specific_root(host, by_value)
    if best_value is None:
        return None, False
    best = by_value[best_value]
    best_v = session.scalars(
        scoped(Verification, org_id).where(Verification.asset_id == best.id)
    ).one_or_none()
    verified = (
        best_v is not None
        and ownership_state(best_v.status, best_v.expires_at, datetime.now(UTC))
        is OwnershipState.VERIFIED
    )
    return best, verified


def archive_root_domain(
    session: Session, org_id: UUID, asset_id: UUID, *, actor_id: UUID | None
) -> Asset:
    """Mark a root domain and everything discovered under it inactive, and commit.

    Findings and scan history are kept; `start_scan` refuses inactive roots. Scans of the root
    that are queued or running are cancelled in the same transaction, so they show as
    `cancelled` in their history, and so do their unfinished jobs. Nothing is revoked in Celery:
    worker tasks that are already queued or running see the cancelled scan or the inactive root
    and drop their output instead of writing it (ADR 0021). Archiving an archived root changes
    nothing. Raises `AssetNotFound` unless `asset_id` is one of the org's root domains.
    """
    # A plain read: any lock here would later be upgraded by `_lock_root`, and two archives
    # holding it key-share would deadlock upgrading (same rule as persistence, ADR 0021).
    current = session.scalars(scoped(Asset, org_id).where(Asset.id == asset_id)).one_or_none()
    if current is None or current.type != AssetType.DOMAIN or current.parent_id is not None:
        raise AssetNotFound("Asset not found.")
    if not current.is_active:
        return current
    # Scan rows before the root, the order `run_check` uses (`load_job_scan`, then persistence):
    # the other order deadlocks against a worker persisting at the same moment (ADR 0021).
    cancelled = _cancel_scans(session, org_id, current.id)
    root = _lock_root(session, org_id, current.id)
    if not root.is_active:  # archived while we waited: that archive did all of this
        session.rollback()
        return root
    # Discovered assets are always direct children: the pipeline parents them to the scan root.
    archived = session.scalars(
        update(Asset)
        .where(
            Asset.org_id == org_id,
            (Asset.id == root.id) | (Asset.parent_id == root.id),
            Asset.is_active.is_(True),
        )
        .values(is_active=False, deactivated_at=datetime.now(UTC), updated_at=func.now())
        .returning(Asset.id),
        execution_options={"synchronize_session": "fetch"},
    ).all()
    audit(
        session,
        org_id,
        "asset.root_archived",
        actor_id=actor_id,
        target_type="asset",
        target_id=str(root.id),
        details={
            "value": root.value,
            "children": len(archived) - 1,
            "scans_cancelled": len(cancelled),
        },
    )
    for scan_id in cancelled:
        audit(
            session,
            org_id,
            "scan.cancelled",
            actor_id=actor_id,
            target_type="scan",
            target_id=str(scan_id),
            details={"reason": "root_archived"},
        )
    session.commit()
    return root


def set_asset_tags(
    session: Session,
    org_id: UUID,
    asset_id: UUID,
    tags: Sequence[str],
    *,
    actor_id: UUID | None,
) -> Asset:
    """Replace an asset's user-managed tags, preserving AI-owned `notable`, and commit.

    Validates and normalizes `tags` before taking the row lock so invalid input never waits on
    another writer. Raises `InvalidAssetValue` for invalid or reserved tags and `AssetNotFound`
    if the asset doesn't exist or belongs to another org.
    """
    user_tags = list(normalize_asset_tags(tags))
    asset = session.scalars(
        scoped(Asset, org_id).where(Asset.id == asset_id).with_for_update(),
        execution_options={"populate_existing": True},
    ).one_or_none()
    if asset is None:
        raise AssetNotFound("Asset not found.")
    previous_tags = list(asset.tags or ())
    had_notable = NOTABLE_TAG in previous_tags
    next_tags = [*user_tags, NOTABLE_TAG] if had_notable else user_tags
    if previous_tags == next_tags:
        session.commit()
        return asset
    asset.tags = next_tags
    audit(
        session,
        org_id,
        "asset.tags_changed",
        actor_id=actor_id,
        target_type="asset",
        target_id=str(asset.id),
        details={
            "value": asset.value,
            "added": [tag for tag in next_tags if tag not in previous_tags],
            "removed": [tag for tag in previous_tags if tag not in next_tags],
            "tags": next_tags,
        },
    )
    session.commit()
    return asset


def _lock_root(session: Session, org_id: UUID, root_id: UUID) -> Asset:
    """Lock the root for `archive_root_domain`, after it has locked the root's scan rows.

    Re-reads the row: another archive may have committed while we waited for a scan row.
    Archiving an archived root changes nothing, so the caller must stop when it is inactive.
    """
    return session.scalars(
        scoped(Asset, org_id).where(Asset.id == root_id).with_for_update(),
        execution_options={"populate_existing": True},
    ).one()


def _cancel_scans(session: Session, org_id: UUID, root_id: UUID) -> Sequence[UUID]:
    """Cancel the root's queued/running scans and their unfinished jobs, without committing.

    Returned IDs are the scans cancelled by this call. Shares its statement with user
    cancellation (`services.scans.cancel_root_scans`); the lock order stays scan-then-job
    and the root lock is taken once, afterwards (ADR 0021).
    """
    return cancel_root_scans(session, org_id, root_id, job_error="Root domain was archived.")


def _scannable_hostname(raw: str) -> str:
    name = normalize_hostname(raw)  # raises InvalidAssetValue with a specific message
    try:
        return check_public_hostname(name, public_suffix.classify(name))
    except ScopeError as exc:
        raise InvalidAssetValue(str(exc)) from None


_UPSERT_CHUNK_SIZE = 500


def record_asset(
    session: Session,
    org_id: UUID,
    asset_type: AssetType,
    value: str,
    *,
    source: AssetSource,
    parent_id: UUID | None = None,
    seen_at: datetime | None = None,
    scan_id: UUID | None = None,
    reclaim_archived_parent: bool = False,
) -> Asset:
    """Insert the asset or, if the org already has it, mark it seen again. Doesn't commit.

    `scan_id` records which scan discovered it, so a later diff can attribute the discovery to
    that scan even when scans overlap (ADR 0027); user-added roots pass none.
    One atomic `INSERT ... ON CONFLICT`, so concurrent scans can't create duplicates.
    Re-seeing an asset never downgrades `source=user` and keeps its first parent unless
    `reclaim_archived_parent=True` re-parents a discovered subdomain/URL from an archived root;
    a user adding a discovered asset detaches it, since user-added assets are roots.
    Raises `InvalidAssetValue` for values that can't be normalized
    and `AssetNotFound` if `parent_id` isn't one of the org's assets.
    """
    return record_assets(
        session,
        org_id,
        ((asset_type, value),),
        source=source,
        parent_id=parent_id,
        seen_at=seen_at,
        scan_id=scan_id,
        reclaim_archived_parent=reclaim_archived_parent,
    )[0]


def record_assets(
    session: Session,
    org_id: UUID,
    assets: Sequence[tuple[AssetType, str]],
    *,
    source: AssetSource,
    parent_id: UUID | None = None,
    seen_at: datetime | None = None,
    scan_id: UUID | None = None,
    reclaim_archived_parent: bool = False,
) -> list[Asset]:
    """Batch version of `record_asset` sharing one parent lock check and chunked upserts."""
    if (
        parent_id is not None
        and source == AssetSource.USER
        and not all(asset_type is AssetType.URL for asset_type, _ in assets)
    ):
        raise InvalidAssetValue(
            "User-added assets are roots; only discovered assets have a parent."
        )
    if not assets:
        return []
    deduped: list[tuple[AssetType, str]] = []
    seen_keys: set[tuple[AssetType, str]] = set()
    for asset_type, value in assets:
        normalized = normalize_asset_value(asset_type, value)
        key = (asset_type, normalized)
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(key)
    if parent_id is not None:
        _lock_existing_assets(session, org_id, {parent_id})
    seen = seen_at or datetime.now(UTC)
    reclaim = reclaim_archived_parent and parent_id is not None
    rows_out: list[Asset] = []
    for start in range(0, len(deduped), _UPSERT_CHUNK_SIZE):
        chunk = deduped[start : start + _UPSERT_CHUNK_SIZE]
        values = [
            {
                "id": uuid7(),
                "org_id": org_id,
                "type": asset_type,
                "value": normalized,
                "source": source,
                "parent_id": parent_id,
                "first_seen": seen,
                "last_seen": seen,
                "first_seen_scan_id": scan_id,
            }
            for asset_type, normalized in chunk
        ]
        rows_out.extend(
            session.scalars(
                _asset_upsert_stmt(values, reclaim_archived_parent=reclaim),
                execution_options={"populate_existing": True},
            ).all()
        )
    if reclaim and parent_id is not None:
        reclaimed_sub_ids = [
            row.id
            for row in rows_out
            if row.type is AssetType.SUBDOMAIN
            and row.source is AssetSource.DISCOVERED
            and row.parent_id == parent_id
        ]
        if reclaimed_sub_ids:
            session.execute(
                delete(AssetRelation).where(
                    AssetRelation.org_id == org_id,
                    AssetRelation.from_asset_id.in_(reclaimed_sub_ids),
                    AssetRelation.kind == RelationKind.SUBDOMAIN_OF,
                    AssetRelation.to_asset_id != parent_id,
                )
            )
    return rows_out


def _asset_upsert_stmt(
    values: list[dict[str, Any]], *, reclaim_archived_parent: bool = False
) -> Any:
    stmt = insert(Asset).values(values)
    new = stmt.excluded
    # Only a sighting after the scan that found it gone reactivates it; delayed older results don't.
    reactivate = Asset.deactivated_at.is_(None) | (new.last_seen > Asset.deactivated_at)
    parent_cases: list[tuple[Any, Any]] = [(new.source == AssetSource.USER, new.parent_id)]
    if reclaim_archived_parent:
        parent_row = aliased(Asset)
        archived_parent = (
            select(literal(1))
            .where(
                parent_row.org_id == Asset.org_id,
                parent_row.id == Asset.parent_id,
                parent_row.is_active.is_(False),
            )
            .exists()
        )
        parent_cases.append(
            (
                (Asset.source == AssetSource.DISCOVERED)
                & Asset.type.in_((AssetType.SUBDOMAIN, AssetType.URL))
                & Asset.parent_id.is_not(None)
                & Asset.parent_id.is_distinct_from(new.parent_id)
                & archived_parent,
                new.parent_id,
            )
        )
    return stmt.on_conflict_do_update(
        index_elements=[Asset.org_id, Asset.type, Asset.value],
        set_={
            # greatest/least: results processed out of order never move the window backwards.
            "last_seen": func.greatest(Asset.last_seen, new.last_seen),
            "first_seen": func.least(Asset.first_seen, new.first_seen),
            "first_seen_scan_id": case(
                (new.first_seen < Asset.first_seen, new.first_seen_scan_id),
                else_=Asset.first_seen_scan_id,
            ),
            "is_active": reactivate,
            "deactivated_at": case((reactivate, null()), else_=Asset.deactivated_at),
            "source": case((Asset.source == AssetSource.USER, Asset.source), else_=new.source),
            # User-added domains detach (`parent_id=None`), while user-added URLs keep their
            # covering root; discovered assets keep their existing parent unless reclaiming from
            # an archived root (ADR 0049).
            "parent_id": case(*parent_cases, else_=Asset.parent_id),
            "updated_at": func.now(),
        },
    ).returning(Asset)


def record_relation(
    session: Session,
    org_id: UUID,
    from_asset_id: UUID,
    to_asset_id: UUID,
    kind: RelationKind,
    *,
    seen_at: datetime | None = None,
) -> AssetRelation:
    """Insert the edge or mark it seen again. Doesn't commit.

    Raises `AssetNotFound` unless both endpoints are the org's assets.
    """
    return record_relations(
        session, org_id, ((from_asset_id, to_asset_id, kind),), seen_at=seen_at
    )[0]


def record_relations(
    session: Session,
    org_id: UUID,
    edges: Sequence[tuple[UUID, UUID, RelationKind]],
    *,
    seen_at: datetime | None = None,
) -> list[AssetRelation]:
    """Batch version of `record_relation` sharing one endpoint lock and chunked upserts."""
    if not edges:
        return []
    deduped: list[tuple[UUID, UUID, RelationKind]] = []
    seen_keys: set[tuple[UUID, UUID, RelationKind]] = set()
    endpoints: set[UUID] = set()
    for from_asset_id, to_asset_id, kind in edges:
        if from_asset_id == to_asset_id:
            raise InvalidAssetValue("An asset can't be related to itself.")
        key = (from_asset_id, to_asset_id, kind)
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(key)
            endpoints.add(from_asset_id)
            endpoints.add(to_asset_id)
    _lock_existing_assets(session, org_id, endpoints)
    seen = seen_at or datetime.now(UTC)
    rows_out: list[AssetRelation] = []
    for start in range(0, len(deduped), _UPSERT_CHUNK_SIZE):
        chunk = deduped[start : start + _UPSERT_CHUNK_SIZE]
        stmt = insert(AssetRelation).values(
            [
                {
                    "id": uuid7(),
                    "org_id": org_id,
                    "from_asset_id": from_asset_id,
                    "to_asset_id": to_asset_id,
                    "kind": kind,
                    "first_seen": seen,
                    "last_seen": seen,
                }
                for from_asset_id, to_asset_id, kind in chunk
            ]
        )
        new = stmt.excluded
        stmt = stmt.on_conflict_do_update(
            index_elements=[
                AssetRelation.org_id,
                AssetRelation.from_asset_id,
                AssetRelation.to_asset_id,
                AssetRelation.kind,
            ],
            set_={
                "last_seen": func.greatest(AssetRelation.last_seen, new.last_seen),
                "first_seen": func.least(AssetRelation.first_seen, new.first_seen),
            },
        )
        rows_out.extend(
            session.scalars(
                stmt.returning(AssetRelation), execution_options={"populate_existing": True}
            ).all()
        )
    return rows_out


def _lock_existing_assets(session: Session, org_id: UUID, ids: Collection[UUID]) -> None:
    """Raise `AssetNotFound` unless all `ids` are the org's assets.

    FOR KEY SHARE (needs `read=True` too, else it's FOR NO KEY UPDATE) keeps them from being
    deleted until the transaction ends, so the insert that references them can't fail on its
    foreign key (and abort the caller's transaction) instead. Key-share locks don't conflict
    with each other, so concurrent scans touching the same assets don't serialize.
    """
    found = session.scalars(
        scoped(Asset, org_id).where(Asset.id.in_(ids)).with_for_update(read=True, key_share=True)
    ).all()
    if len(found) != len(ids):
        raise AssetNotFound("Asset not found.")

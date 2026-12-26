"""Normalize and persist a scanner result inside the caller's transaction (no commit)."""

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid5

from pydantic import JsonValue
from sqlalchemy import case, delete, func, literal, tuple_
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, aliased
from sqlalchemy.sql.elements import ColumnElement

from attacksurf.domain.assets import (
    AssetNotFound,
    AssetReassigned,
    AssetSource,
    AssetType,
    RelationKind,
    hostname_is_under,
    url_hostname,
)
from attacksurf.domain.events import FindingCreated, FindingReopened
from attacksurf.domain.findings import (
    SUPPRESSED_STATUSES,
    Confidence,
    FindingStatus,
    Severity,
    finding_fingerprint,
)
from attacksurf.domain.ids import uuid7
from attacksurf.domain.rules import RULES, Rule, get_rule
from attacksurf.domain.scanners import (
    AssetObservation,
    AssetRef,
    DiscoveredRelation,
    RawEvidence,
    RawFinding,
    ScanOutput,
)
from attacksurf.domain.scans import ScanCancelled
from attacksurf.infra.db.models import (
    Asset,
    AssetRelation,
    Evidence,
    Finding,
    FindingObservation,
    Scan,
)
from attacksurf.infra.db.tenancy import get_scoped, scoped
from attacksurf.services.assets import (
    record_asset,
    record_assets,
    record_relation,
    record_relations,
)
from attacksurf.services.scans import TERMINAL
from attacksurf.services.static_references import MAX_INFO_REFERENCES, record_static_references

OBSERVED_AT = "observed_at"


def persist_scan_output(
    session: Session,
    scan: Scan,
    asset_id: UUID,
    output: ScanOutput,
    *,
    catalog: Mapping[str, Rule] = RULES,
    discovered_limit: int | None = None,
    scanner: str | None = None,
) -> list[FindingCreated | FindingReopened]:
    """Upsert observed data; caller commits then dispatches returned events.

    References may name only the input or explicitly discovered assets. Plugins cannot choose
    an org, a row ID, ownership, lifecycle state, or human-facing rule text. `discovered_limit`
    (from the scan profile) caps what one root can add per run: a huge zone must not flood the
    tenant with assets. The limit covers the root's discovered assets in total (what exists plus
    what this run adds), so a huge zone can't be crawled in chunks across rescans. Relations
    and findings about dropped names are skipped: they are not attached to another asset, and
    exceeding the cap never fails the job. Wildcard-zone markers are merged into `Asset.details`
    for the root and the discovered zones that survived the cap (ADR 0022).

    `scanner` is the `Job.scanner` name that produced the output; it is stored on each finding
    so the diff stage can fix a finding only when its own scanner succeeded (ADR 0027). A
    suppressed finding is reopened (and reported as `FindingReopened`) when this output differs
    materially from what the user suppressed.

    Raises `ScanCancelled` for a cancelled scan, `AssetNotFound` when the scan's root is
    archived (ADR 0021), and `AssetReassigned` when the input asset moved under a more
    specific root domain while the job ran (ADR 0049). Locks are taken in the order
    `archive_root_domain` uses (scan rows, then the root): the caller already holds the scan
    row lock. The root is read `FOR KEY SHARE`, which never conflicts with the archive, or
    locked `FOR UPDATE` once when the cap or a root wildcard marker needs it. The input and
    discovered assets are then locked/upserted in a stable type/value order, so overlapping
    roots can't deadlock on opposite answer orders.
    """
    asset = get_scoped(session, Asset, asset_id, scan.org_id)
    if asset is None:
        raise AssetNotFound("Asset not found.")
    if scan.status in TERMINAL:
        raise ScanCancelled("Scan was cancelled.")
    input_ref = (asset.type, asset.value)
    root = _lock_root(session, scan, asset, output, discovered_limit=discovered_limit)
    asset = _ensure_input_owned(session, scan, asset, asset_id)
    root_ref = (root.type, root.value)
    # Every name the plugin reported is a valid reference, including ones the cap or a nested
    # active root will drop (a reference to a name it never reported is still a plugin bug and
    # fails the job). The scan root is always valid: a subdomain may CNAME to its apex.
    declared = {input_ref, root_ref} | {(a.type, a.value) for a in output.assets}
    _validate_references(output, declared, catalog)
    output, admitted = _scope_output_assets(
        session, scan, root, asset, output, root_ref=root_ref, discovered_limit=discovered_limit
    )
    seen = scan.started_at or scan.created_at
    _reclaim_archived_root_assets(session, scan, output.assets)
    rows: dict[tuple[AssetType, str], Asset] = {root_ref: root}
    refs: dict[tuple[AssetType, str], UUID] = {root_ref: root.id}
    # The root exists independently of this output; `_usable` may link a subdomain's CNAME to it.
    written: set[tuple[AssetType, str]] = {root_ref}
    _persist_assets(
        session,
        scan,
        asset_id=asset_id,
        input_ref=input_ref,
        root_ref=root_ref,
        discovered=output.assets,
        seen=seen,
        written=written,
        refs=refs,
        rows=rows,
    )
    asset = rows[input_ref]
    _apply_observations(
        output,
        rows=rows,
        written=written,
        input_ref=input_ref,
        admitted=admitted,
        seen=seen,
        scan_id=scan.id,
    )
    if output.static_references is not None:
        _apply_static_references(session, scan, asset, root, output.static_references, seen=seen)
    # The cap may have dropped a discovered name; links to it are skipped, never guessed.
    _persist_relations(
        session,
        scan,
        output.relations,
        written=written,
        refs=refs,
        input_ref=input_ref,
        admitted=admitted,
        seen=seen,
    )
    _mark_wildcards(rows, output.wildcard_zones)
    events: list[FindingCreated | FindingReopened] = []
    for raw in output.findings:
        target_ref = (raw.asset.type, raw.asset.value) if raw.asset else input_ref
        if not _usable(raw.asset, written, input_ref, admitted):
            continue  # reported for an asset the cap dropped: nothing to attach it to
        target_id = refs[target_ref]
        finding_id, created, reopened = _upsert_finding(
            session, scan, target_id, raw, get_rule(raw.rule_id, catalog), scanner=scanner
        )
        event = _finding_event(scan, finding_id, created=created, reopened=reopened)
        if event is not None:
            events.append(event)
        _upsert_evidence(session, scan, finding_id, raw, seen)
    return events


def _persist_assets(
    session: Session,
    scan: Scan,
    *,
    asset_id: UUID,
    input_ref: tuple[AssetType, str],
    root_ref: tuple[AssetType, str],
    discovered: tuple[AssetRef, ...],
    seen: datetime,
    written: set[tuple[AssetType, str]],
    refs: dict[tuple[AssetType, str], UUID],
    rows: dict[tuple[AssetType, str], Asset],
) -> None:
    def _register(row: Asset) -> None:
        key = (row.type, row.value)
        written.add(key)
        refs[key] = row.id
        rows[key] = row

    def _record_run(run: tuple[tuple[AssetType, str], ...]) -> None:
        if len(run) == 1:
            asset_type, value = run[0]
            _register(
                record_asset(
                    session,
                    scan.org_id,
                    asset_type,
                    value,
                    source=AssetSource.DISCOVERED,
                    parent_id=scan.root_asset_id,
                    seen_at=seen,
                    scan_id=scan.id,
                )
            )
            return
        for row in record_assets(
            session,
            scan.org_id,
            run,
            source=AssetSource.DISCOVERED,
            parent_id=scan.root_asset_id,
            seen_at=seen,
            scan_id=scan.id,
        ):
            _register(row)

    ordered = _ordered_asset_refs(input_ref, root_ref, discovered)
    input_pos = next((idx for idx, ref in enumerate(ordered) if ref == input_ref), None)
    if input_pos is None:
        if ordered:
            _record_run(ordered)
        return
    if ordered[:input_pos]:
        _record_run(ordered[:input_pos])
    _register(_lock_input(session, scan, asset_id))
    if ordered[input_pos + 1 :]:
        _record_run(ordered[input_pos + 1 :])


def _persist_relations(
    session: Session,
    scan: Scan,
    relations: tuple[DiscoveredRelation, ...],
    *,
    written: set[tuple[AssetType, str]],
    refs: dict[tuple[AssetType, str], UUID],
    input_ref: tuple[AssetType, str],
    admitted: set[tuple[AssetType, str]] | None,
    seen: datetime,
) -> None:
    edges = [
        (
            refs[(relation.from_asset.type, relation.from_asset.value)],
            refs[(relation.to_asset.type, relation.to_asset.value)],
            relation.kind,
        )
        for relation in relations
        if _usable(relation.from_asset, written, input_ref, admitted)
        and _usable(relation.to_asset, written, input_ref, admitted)
    ]
    if len(edges) == 1:
        record_relation(session, scan.org_id, *edges[0], seen_at=seen)
    elif edges:
        record_relations(session, scan.org_id, edges, seen_at=seen)


def _finding_event(
    scan: Scan, finding_id: UUID, *, created: bool, reopened: bool
) -> FindingCreated | FindingReopened | None:
    if created:
        return FindingCreated(scan.org_id, scan.id, finding_id)
    return FindingReopened(scan.org_id, scan.id, finding_id) if reopened else None


def _lock_root(
    session: Session,
    scan: Scan,
    asset: Asset,
    output: ScanOutput,
    *,
    discovered_limit: int | None,
) -> Asset:
    """Take the one root lock this persist needs, in the archive-compatible order.

    The cap needs the write lock (it counts and admits under it); a wildcard marker on the input
    root does too, because the marker updates the root row. A key-share lock is never upgraded:
    concurrent persists would deadlock doing that, so the choice is made before locking.
    """
    input_ref = (asset.type, asset.value)
    marks_input = any((z.type, z.value) == input_ref for z in output.wildcard_zones)
    if marks_input and asset.id != scan.root_asset_id:
        raise ValueError("wildcard markers apply to the scan root")
    if discovered_limit is not None or marks_input:
        return _writable_root(session, scan)
    return _check_root_archived(session, scan)


def _check_root_archived(session: Session, scan: Scan) -> Asset:
    """Fresh read of the scan's root; raises `AssetNotFound` unless it is active.

    `FOR KEY SHARE`, not `FOR UPDATE`: the caller already holds the scan row lock, and
    `archive_root_domain` takes rows scan-then-root, so waiting for the root's write lock here
    could deadlock against an archive that is waiting for this scan. Key-share still makes the
    archive's `UPDATE` of the root wait, so the rows next to this read's writes can't vanish
    under it.
    """
    root = session.scalars(
        scoped(Asset, scan.org_id)
        .where(Asset.id == scan.root_asset_id)
        .with_for_update(read=True, key_share=True),
        execution_options={"populate_existing": True},
    ).one_or_none()
    if root is None or not root.is_active:
        raise AssetNotFound("Root asset is archived.")
    return root


def _writable_root(session: Session, scan: Scan) -> Asset:
    """Lock the root `FOR UPDATE`, after the caller locked its scan rows (the cap path only).

    One exclusive lock, never an upgrade from the key-share read: two persists upgrading it
    would block on each other and deadlock. An archive that arrives later waits for this
    transaction and then deactivates what it wrote.
    """
    root = session.scalars(
        scoped(Asset, scan.org_id).where(Asset.id == scan.root_asset_id).with_for_update(),
        execution_options={"populate_existing": True},
    ).one_or_none()
    if root is None or not root.is_active:
        raise AssetNotFound("Root asset is archived.")
    return root


def _validate_references(
    output: ScanOutput, declared: set[tuple[AssetType, str]], catalog: Mapping[str, Rule]
) -> None:
    """Before any write: a malformed plugin fails its whole job, atomically."""
    for relation in output.relations:
        _resolve(declared, relation.from_asset)
        _resolve(declared, relation.to_asset)
    for zone in output.wildcard_zones:
        _resolve(declared, zone)
    for observation in output.observations:
        _resolve(declared, observation.asset)
    for raw in output.findings:
        get_rule(raw.rule_id, catalog)
        if raw.asset:
            _resolve(declared, raw.asset)


_ASSET_ORDER = {asset_type: index for index, asset_type in enumerate(AssetType)}


def _ordered_asset_refs(
    input_ref: tuple[AssetType, str],
    root_ref: tuple[AssetType, str],
    assets: tuple[AssetRef, ...],
) -> tuple[tuple[AssetType, str], ...]:
    """Input + discovered refs in the one order every persistence transaction locks them."""
    refs = {input_ref, root_ref}
    refs.update((asset.type, asset.value) for asset in assets)
    refs.discard(root_ref)
    return tuple(sorted(refs, key=lambda ref: (_ASSET_ORDER[ref[0]], ref[1])))


def _ensure_input_owned(session: Session, scan: Scan, asset: Asset, asset_id: UUID) -> Asset:
    if asset.id == scan.root_asset_id:
        return asset
    refreshed = session.scalars(
        scoped(Asset, scan.org_id).where(Asset.id == asset_id),
        execution_options={"populate_existing": True},
    ).one_or_none()
    if refreshed is None:
        raise AssetNotFound("Asset not found.")
    if refreshed.parent_id != scan.root_asset_id:
        raise AssetReassigned("Asset moved to a more specific root domain.")
    return refreshed


def _scope_output_assets(
    session: Session,
    scan: Scan,
    root: Asset,
    asset: Asset,
    output: ScanOutput,
    *,
    root_ref: tuple[AssetType, str],
    discovered_limit: int | None,
) -> tuple[ScanOutput, set[tuple[AssetType, str]] | None]:
    nested_roots = (
        _active_nested_roots(session, scan.org_id, root.value)
        if root.type is AssetType.DOMAIN
        else ()
    )
    admitted: set[tuple[AssetType, str]] | None = None
    if nested_roots:
        in_scope = _exclude_nested_root_assets(output.assets, nested_roots)
        if len(in_scope) != len(output.assets):
            admitted = {(ref.type, ref.value) for ref in in_scope} | {root_ref}
            output = output.model_copy(update={"assets": in_scope})
    if discovered_limit is not None:
        keep = _admit(
            session, scan.org_id, scan.root_asset_id, asset, output, limit=discovered_limit
        )
        admitted = {(ref.type, ref.value) for ref in keep} | {root_ref}
        output = output.model_copy(update={"assets": keep})
    return output, admitted


def _lock_input(session: Session, scan: Scan, asset_id: UUID) -> Asset:
    row = session.scalars(
        scoped(Asset, scan.org_id).where(Asset.id == asset_id).with_for_update(),
        execution_options={"populate_existing": True},
    ).one_or_none()
    if row is None:
        raise AssetNotFound("Asset not found.")
    if scan.root_asset_id not in (row.id, row.parent_id):
        raise AssetReassigned("Asset moved to a more specific root domain.")
    return row


def _active_nested_roots(session: Session, org_id: UUID, root_value: str) -> tuple[str, ...]:
    """Active root domains strictly beneath `root_value` in the same org (ADR 0049)."""
    escaped = root_value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    rows = session.scalars(
        scoped(Asset, org_id)
        .where(
            Asset.type == AssetType.DOMAIN,
            Asset.parent_id.is_(None),
            Asset.is_active.is_(True),
            Asset.value.like(f"%.{escaped}", escape="\\"),
        )
        .with_only_columns(Asset.value)
    ).all()
    return tuple(value for value in rows if value.endswith(f".{root_value}"))


def _exclude_nested_root_assets(
    assets: tuple[AssetRef, ...], nested_roots: tuple[str, ...]
) -> tuple[AssetRef, ...]:
    """Drop discovered subdomains and URLs owned by a more-specific active root."""
    kept: list[AssetRef] = []
    for ref in assets:
        if ref.type is AssetType.SUBDOMAIN and any(
            hostname_is_under(ref.value, nested) for nested in nested_roots
        ):
            continue
        if ref.type is AssetType.URL:
            host = url_hostname(ref.value)
            if host is not None and any(hostname_is_under(host, nested) for nested in nested_roots):
                continue
        kept.append(ref)
    return tuple(kept)


def _reclaim_archived_root_assets(
    session: Session, scan: Scan, assets: tuple[AssetRef, ...]
) -> None:
    """Re-parent discovered assets under an archived root back to this active scan root."""
    keys = sorted(
        {
            (ref.type, ref.value)
            for ref in assets
            if ref.type in {AssetType.SUBDOMAIN, AssetType.URL}
        },
        key=lambda ref: (_ASSET_ORDER[ref[0]], ref[1]),
    )
    if not keys:
        return
    parent = aliased(Asset)
    rows = session.scalars(
        scoped(Asset, scan.org_id)
        .join(parent, (parent.id == Asset.parent_id) & (parent.org_id == scan.org_id))
        .where(
            Asset.source == AssetSource.DISCOVERED,
            Asset.parent_id != scan.root_asset_id,
            parent.is_active.is_(False),
            tuple_(Asset.type, Asset.value).in_(keys),
        )
        .order_by(Asset.type, Asset.value)
        .with_for_update(of=Asset),
        execution_options={"populate_existing": True},
    ).all()
    if not rows:
        return
    sub_ids = [row.id for row in rows if row.type is AssetType.SUBDOMAIN]
    for row in rows:
        row.parent_id = scan.root_asset_id
    if sub_ids:
        session.execute(
            delete(AssetRelation).where(
                AssetRelation.org_id == scan.org_id,
                AssetRelation.from_asset_id.in_(sub_ids),
                AssetRelation.kind == RelationKind.SUBDOMAIN_OF,
                AssetRelation.to_asset_id != scan.root_asset_id,
            )
        )
    session.flush()


def _apply_observations(
    output: ScanOutput,
    *,
    rows: dict[tuple[AssetType, str], Asset],
    written: set[tuple[AssetType, str]],
    input_ref: tuple[AssetType, str],
    admitted: set[tuple[AssetType, str]] | None,
    seen: datetime,
    scan_id: UUID,
) -> None:
    for observation in output.observations:
        if not _usable(observation.asset, written, input_ref, admitted):
            continue
        row = rows.get((observation.asset.type, observation.asset.value))
        if row is not None:
            _observe(row, observation, seen, scan_id)


def _apply_static_references(
    session: Session,
    scan: Scan,
    asset: Asset,
    root: Asset,
    references: tuple[Any, ...],
    *,
    seen: datetime,
) -> None:
    if asset.id != root.id or asset.type not in {AssetType.REPO, AssetType.BINARY}:
        raise ValueError("static references require a repository or binary root")
    details = record_static_references(session, scan, asset, references, seen=seen)
    details_to_store: dict[str, JsonValue] = dict(details)
    if (scan.stats or {}).get("static_references_written") and isinstance(
        (asset.details or {}).get("static_references"), dict
    ):
        details_to_store = _merge_static_reference_details(
            asset.details["static_references"], details_to_store
        )
    _observe(
        asset,
        AssetObservation(
            asset=AssetRef(type=asset.type, value=asset.value),
            details={"static_references": details_to_store},
        ),
        seen,
        scan.id,
    )
    scan.stats = {**(scan.stats or {}), "static_references_written": True}
    if asset.type is AssetType.REPO:
        existing = (scan.stats or {}).get("repo_summary_inventory")
        inv = dict(existing) if isinstance(existing, dict) else {}
        info_only = details_to_store.get("info_only")
        if isinstance(info_only, list):
            inv["external_references"] = list(info_only)
            scan.stats = {**(scan.stats or {}), "repo_summary_inventory": inv}


def _merge_static_reference_details(
    existing: Mapping[str, Any], incoming: Mapping[str, JsonValue]
) -> dict[str, JsonValue]:
    prev_raw = existing.get("info_only")
    new_raw = incoming.get("info_only")
    prev_items = [str(item) for item in prev_raw] if isinstance(prev_raw, list) else []
    new_items = [str(item) for item in new_raw] if isinstance(new_raw, list) else []
    merged = sorted({*prev_items, *new_items})
    truncated = (
        bool(existing.get("truncated"))
        or bool(incoming.get("truncated"))
        or (len(merged) > MAX_INFO_REFERENCES)
    )
    return {
        "info_only": list(merged[:MAX_INFO_REFERENCES]),
        "truncated": truncated,
    }


def _observe(row: Asset, observation: AssetObservation, seen: datetime, scan_id: UUID) -> None:
    """Merge details and apply a lifecycle claim without moving state backwards.

    A scanner may deactivate only a discovered asset (`source == AssetSource.DISCOVERED`):
    user-added domains and user-added URLs stay active even when probes fail or DNS no longer
    resolves. Details are only replaced by an observation at least as
    new as the stored one, so a delayed older result cannot erase newer records; lifecycle has
    its own monotonic checks below. The scan that deactivated the asset is recorded, so an
    overlapping scan's diff never claims it (ADR 0027).
    """
    if observation.details:
        observed_at = _details_time(row.details)
        if observed_at is None or seen >= observed_at:
            row.details = {
                **(row.details or {}),
                **observation.details,
                OBSERVED_AT: seen.isoformat(),
            }
    if observation.active is None:
        return
    if observation.active:
        row.last_seen = max(row.last_seen, seen)
        if row.deactivated_at is None or seen > row.deactivated_at:
            row.is_active = True
            row.deactivated_at = None
            row.deactivated_by_scan_id = None
        return
    if row.source == AssetSource.DISCOVERED and row.parent_id is not None and seen >= row.last_seen:
        # Advance even when already inactive: a later negative observation must outrank a
        # delayed positive one that would otherwise pass the reactivation check.
        if row.deactivated_at is None or seen > row.deactivated_at:
            row.deactivated_at = seen
            row.deactivated_by_scan_id = scan_id
        row.is_active = False


def _details_time(details: object) -> datetime | None:
    """When the stored details were observed, or None for rows written before this marker."""
    if not isinstance(details, dict):
        return None
    raw = details.get(OBSERVED_AT)
    if not isinstance(raw, str):
        return None
    try:
        value = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _upsert_evidence(
    session: Session, scan: Scan, finding_id: UUID, raw: RawFinding, seen: datetime
) -> None:
    for evidence in raw.evidence:
        digest = hashlib.sha256(
            f"{finding_id}:{evidence.kind}:{_canonical_json(evidence.data)}".encode()
        ).hexdigest()
        # Replay of a task/scan cannot append the same evidence again. No schema change.
        session.execute(
            insert(Evidence)
            .values(
                id=uuid5(scan.id, digest),
                org_id=scan.org_id,
                finding_id=finding_id,
                kind=evidence.kind,
                data=evidence.data,
                captured_at=seen,
            )
            .on_conflict_do_nothing(index_elements=[Evidence.id])
        )


def _resolve(allowed: set[tuple[AssetType, str]], ref: AssetRef) -> None:
    if (ref.type, ref.value) not in allowed:
        raise ValueError("unknown asset reference")


def _usable(
    ref: AssetRef | None,
    written: set[tuple[AssetType, str]],
    input_ref: tuple[AssetType, str],
    admitted: set[tuple[AssetType, str]] | None,
) -> bool:
    """Whether a reference has a row to point at (or no cap applied to it)."""
    if ref is None:
        return True
    key = (ref.type, ref.value)
    if key == input_ref:
        return True
    if admitted is not None and key not in admitted:
        return False
    return key in written


def _mark_wildcards(
    rows: Mapping[tuple[AssetType, str], Asset], zones: tuple[AssetRef, ...]
) -> None:
    """Merge the wildcard marker into the rows that exist; a cap-dropped zone has no row.

    `details` is a JSONB bag shared with later scanners (#16 adds DNS records), so the marker is
    merged rather than replacing whatever is already there.
    """
    for zone in zones:
        row = rows.get((zone.type, zone.value))
        if row is not None:
            row.details = {**(row.details or {}), "wildcard": True}


def _admit(
    session: Session,
    org_id: UUID,
    root_id: UUID,
    input_asset: Asset,
    output: ScanOutput,
    *,
    limit: int,
) -> tuple[AssetRef, ...]:
    """Limit what one run adds under the root; exposed assets stay within it too.

    The cap is on the root's discovered assets in total (existing rows + new ones), so a large
    zone can never be crawled in chunks across runs. The input asset doesn't count. Scanners
    should stop at their own limit so the cap only has to drop an occasional overflow.

    `root_id` is where rows are actually written (`parent_id=scan.root_asset_id`), so it is also
    what the count must use: a check on a discovered subdomain would otherwise see zero children
    and hand out a fresh allowance for every subdomain.

    `persist_scan_output` already holds the root's `FOR UPDATE` lock for the whole write, so
    overlapping scans of the same root (each locked only on its own `Scan`) can't both read the
    same count and each admit the full allowance.
    """
    candidates = tuple(
        ref
        for ref in output.assets
        if (ref.type, ref.value) != (input_asset.type, input_asset.value)
    )
    if not candidates:
        return ()
    current = int(
        session.scalar(
            scoped(Asset, org_id).where(Asset.parent_id == root_id).with_only_columns(func.count())
        )
        or 0
    )
    existing = {
        (row.type, row.value)
        for row in session.scalars(
            scoped(Asset, org_id).where(
                Asset.parent_id == root_id,
                tuple_(Asset.type, Asset.value).in_([(ref.type, ref.value) for ref in candidates]),
            )
        )
    }
    admitted: list[AssetRef] = []
    room = max(0, limit - current)
    for ref in dict.fromkeys(candidates):  # deterministic order, no duplicate slots used
        if (ref.type, ref.value) in existing:
            admitted.append(ref)
        elif room > 0:
            admitted.append(ref)
            room -= 1
    return tuple(admitted)


def _upsert_finding(
    session: Session,
    scan: Scan,
    asset_id: UUID,
    raw: RawFinding,
    rule: Rule,
    *,
    scanner: str | None,
) -> tuple[UUID, bool, bool]:
    """Insert or refresh one finding; returns `(id, created, reopened)`.

    A suppressed finding is reopened only when this output differs materially from what the user
    suppressed: changed severity/confidence, or an evidence set other than the last observed one
    (compared by digest, so an empty batch is a batch and history is never loaded). The
    comparison is read before the upsert and applied as a conditional `CASE`, so a status change
    committed in between is never overwritten blindly. Every observation is also recorded for
    this scan, which is what `Scan.stats` counts (ADR 0027).
    """
    seen = scan.started_at or scan.created_at
    severity = raw.severity or rule.default_severity
    digest = _evidence_digest(raw.evidence)
    fingerprint = finding_fingerprint(scan.org_id, asset_id, rule.id, raw.location)
    existing = session.execute(
        scoped(Finding, scan.org_id)
        .where(Finding.fingerprint == fingerprint)
        .with_only_columns(
            Finding.id,
            Finding.status,
            Finding.severity,
            Finding.confidence,
            Finding.evidence_digest,
        )
    ).one_or_none()
    reopen = (
        existing is not None
        and existing.status in SUPPRESSED_STATUSES
        and _materially_changed(
            existing.severity,
            existing.confidence,
            existing.evidence_digest,
            new_severity=severity,
            new_confidence=raw.confidence,
            new_digest=digest,
        )
    )
    stmt = insert(Finding).values(
        id=uuid7(),
        org_id=scan.org_id,
        asset_id=asset_id,
        first_seen_scan_id=scan.id,
        last_seen_scan_id=scan.id,
        rule_id=rule.id,
        fingerprint=fingerprint,
        location=raw.location,
        title=rule.title,
        description=rule.description,
        severity=severity,
        confidence=raw.confidence,
        scanner=scanner,
        suppressed=raw.suppressed,
        suppression_reason=raw.suppression_reason,
        evidence_digest=digest,
        first_seen=seen,
        last_seen=seen,
        remediation=rule.render_remediation(raw.remediation_context),
        references=list(rule.references),
    )
    created_id = session.scalar(
        stmt.on_conflict_do_nothing(index_elements=[Finding.org_id, Finding.fingerprint]).returning(
            Finding.id
        )
    )
    if created_id is not None:
        _record_observation(session, scan, created_id, severity, suppressed=raw.suppressed)
        return created_id, True, False
    new = stmt.excluded
    # Equal timestamps still need a deterministic order: replay must not move scan pointers.
    newer = (new.last_seen > Finding.last_seen) | (
        (new.last_seen == Finding.last_seen)
        & (
            Finding.last_seen_scan_id.is_(None)
            | (new.last_seen_scan_id >= Finding.last_seen_scan_id)
        )
    )
    earlier = (new.first_seen < Finding.first_seen) | (
        (new.first_seen == Finding.first_seen)
        & (
            Finding.first_seen_scan_id.is_(None)
            | (new.first_seen_scan_id < Finding.first_seen_scan_id)
        )
    )
    updates: dict[str, ColumnElement] = {
        name: case((newer, getattr(new, name)), else_=getattr(Finding, name))
        for name in (
            "title",
            "description",
            "severity",
            "confidence",
            "remediation",
            "references",
            "last_seen_scan_id",
            "suppressed",
            "suppression_reason",
            "evidence_digest",
        )
    }
    if scanner is not None:
        # An output without provenance (a direct caller) never erases what a scan recorded.
        updates["scanner"] = case((newer, new.scanner), else_=Finding.scanner)
    if reopen:
        # Re-check the current row and the observation order: a delayed older result must not
        # reopen a decision a newer observation already left suppressed.
        updates["status"] = case(
            (
                newer & Finding.status.in_(tuple(SUPPRESSED_STATUSES)),
                literal(FindingStatus.OPEN.value),
            ),
            else_=Finding.status,
        )
    updates.update(
        first_seen=func.least(Finding.first_seen, new.first_seen),
        first_seen_scan_id=case(
            (earlier, new.first_seen_scan_id),
            else_=Finding.first_seen_scan_id,
        ),
        last_seen=func.greatest(Finding.last_seen, new.last_seen),
        updated_at=func.now(),
    )
    finding = session.scalars(
        stmt.on_conflict_do_update(
            index_elements=[Finding.org_id, Finding.fingerprint],
            set_=updates,
        ).returning(Finding),
        execution_options={"populate_existing": True},
    ).one()
    _record_observation(session, scan, finding.id, severity, suppressed=raw.suppressed)
    return finding.id, False, reopen and finding.status is FindingStatus.OPEN


def _record_observation(
    session: Session, scan: Scan, finding_id: UUID, severity: Severity, *, suppressed: bool
) -> None:
    """Remember that this scan observed the finding; a replay cannot add a second row."""
    session.execute(
        insert(FindingObservation)
        .values(
            id=uuid7(),
            org_id=scan.org_id,
            scan_id=scan.id,
            finding_id=finding_id,
            severity=severity,
            suppressed=suppressed,
        )
        .on_conflict_do_nothing(
            index_elements=[
                FindingObservation.org_id,
                FindingObservation.scan_id,
                FindingObservation.finding_id,
            ]
        )
    )


def _materially_changed(
    severity: Severity,
    confidence: Confidence,
    digest: str | None,
    *,
    new_severity: Severity,
    new_confidence: Confidence,
    new_digest: str,
) -> bool:
    """Whether this observation differs from what the user suppressed (ADR 0027).

    `digest=None` is a row migrated from before evidence digests existed: its baseline is
    unknown, so the first observation only records the baseline and never reopens on its own.
    """
    if severity != new_severity or confidence != new_confidence:
        return True
    if digest is None:
        return False
    return new_digest != digest


def _evidence_digest(evidence: tuple[RawEvidence, ...]) -> str:
    """SHA-256 of the evidence set, order-insensitive; an empty set has its own digest."""
    keys = sorted({(item.kind.value, _digest_json(item.data)) for item in evidence})
    return hashlib.sha256(json.dumps(keys, ensure_ascii=False).encode()).hexdigest()


# Evidence collections whose order carries no meaning: a DNS RRset's answer set and an RDAP
# registration's statuses. A CNAME record's `values` is the chain path and keeps its order.
_UNORDERED_EVIDENCE_KEYS = ("values", "statuses")
_VOLATILE_CVE_KEYS = frozenset({"epss_score", "epss_percentile", "description"})


def _digest_json(data: dict[str, Any]) -> str:
    """Canonical JSON for material-change comparison.

    A resolver or registry may return the same set in a different order, so unordered
    collections are sorted before hashing; a CNAME chain's order is the path and is kept.
    """
    normalized = dict(data)
    if "secret_hash" in normalized:
        return _canonical_json(
            {
                "secret_hash": normalized["secret_hash"],
                "gitleaks_rule": normalized.get("gitleaks_rule"),
            }
        )
    for key in _UNORDERED_EVIDENCE_KEYS:
        items = normalized.get(key)
        if key == "values" and normalized.get("record") == "CNAME":
            continue
        if isinstance(items, list) and all(isinstance(item, str) for item in items):
            normalized[key] = sorted(items)
    if "vuln_set_sha256" in normalized:
        normalized.pop("cves", None)
        normalized.pop("advisories", None)
        normalized.pop("osv_snapshot", None)
        normalized.pop("max_epss", None)
    else:
        cves = normalized.get("cves")
        if isinstance(cves, list) and all(isinstance(item, dict) for item in cves):
            normalized["cves"] = sorted(
                ({k: v for k, v in item.items() if k not in _VOLATILE_CVE_KEYS} for item in cves),
                key=lambda item: str(item.get("cve_id", "")),
            )
    return _canonical_json(normalized)


_EMPTY_EVIDENCE_DIGEST = _evidence_digest(())


def _canonical_json(data: object) -> str:
    """Same canonical form `_upsert_evidence` hashes, so equal evidence compares equal."""
    return json.dumps(data, sort_keys=True, ensure_ascii=False, allow_nan=False)

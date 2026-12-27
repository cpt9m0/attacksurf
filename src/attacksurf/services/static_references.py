"""Publish static reference edges only for current, tenant-owned DNS scope."""

from collections.abc import Mapping
from datetime import UTC, datetime
from itertools import groupby
from uuid import UUID

from pydantic import JsonValue
from sqlalchemy import and_
from sqlalchemy.orm import Session

from attacksurf.domain.assets import AssetSource, AssetType, RelationKind, hostname_suffixes
from attacksurf.domain.references import StaticReference
from attacksurf.domain.scanners import ALLOWED_WEB_PORTS, AssetRef
from attacksurf.domain.verification import OwnershipState, ownership_state
from attacksurf.infra.db.models import Asset, Scan, Verification
from attacksurf.infra.db.tenancy import scoped
from attacksurf.services.assets import (
    reclaim_archived_root_assets,
    record_assets,
    record_relation,
    record_relations,
)

MAX_INFO_REFERENCES = 50  # Keeps a list of maximum-length origins below the 16 KiB details cap.
_MAX_INFO_REFERENCES = MAX_INFO_REFERENCES


def record_static_references(
    session: Session,
    scan: Scan,
    source: Asset,
    references: tuple[StaticReference, ...],
    *,
    seen: datetime,
) -> dict[str, JsonValue]:
    """Write graph edges and return info-only details. Caller holds the source scan lock."""
    candidates = {
        suffix for ref in references if (host := ref.dns_host) for suffix in hostname_suffixes(host)
    }
    roots: Mapping[str, tuple[UUID, bool]]
    if candidates:
        # Resolve proofs only at publication, never from the artifact or a snapshotted scope.
        # Match all active roots first so an unverified nested root shadows a verified enclosing
        # root instead of letting references attach beneath the broader tree (ADR 0049).
        now = datetime.now(UTC)
        rows = session.execute(
            scoped(Asset, scan.org_id)
            .outerjoin(
                Verification,
                and_(Verification.org_id == Asset.org_id, Verification.asset_id == Asset.id),
            )
            .where(
                Asset.type == AssetType.DOMAIN,
                Asset.source == AssetSource.USER,
                Asset.parent_id.is_(None),
                Asset.is_active.is_(True),
                Asset.value.in_(candidates),
            )
            .with_only_columns(Asset.value, Asset.id, Verification.status, Verification.expires_at)
            .order_by(Asset.id)
            .with_for_update(read=True, key_share=True, of=Asset)
        ).all()
        roots = {
            value: (
                asset_id,
                ownership_state(status, expires_at, now) is OwnershipState.VERIFIED,
            )
            for value, asset_id, status, expires_at in rows
        }
    else:
        roots = {}

    info: set[str] = set()
    discovered: dict[AssetRef, UUID] = {}
    targets: set[UUID] = set()
    for ref in references:
        host = ref.dns_host
        root = (
            next((suffix for suffix in hostname_suffixes(host) if suffix in roots), None)
            if host
            else None
        )
        if root is None or host is None or not roots[root][1]:
            info.add(ref.value)
            continue
        root_id = roots[root][0]
        if root == host:
            targets.add(root_id)
        else:
            discovered[AssetRef(type=AssetType.SUBDOMAIN, value=host)] = root_id
        if ref.is_web:
            if ref.port is None or ref.port in ALLOWED_WEB_PORTS:
                discovered[AssetRef(type=AssetType.URL, value=ref.value)] = root_id
            else:
                info.add(ref.value)

    # Batch consecutive assets under one parent without changing the pipeline's type/value lock
    # order (SUBDOMAIN before URL). An edge's source is not the discovered asset's DNS parent.
    for parent_id, group in groupby(
        sorted(discovered, key=lambda item: (item.type, item.value)), key=discovered.__getitem__
    ):
        batch = [(ref.type, ref.value) for ref in group]
        reclaim_archived_root_assets(session, scan.org_id, batch, target_parent_id=parent_id)
        rows = record_assets(
            session,
            scan.org_id,
            batch,
            source=AssetSource.DISCOVERED,
            parent_id=parent_id,
            seen_at=seen,
            scan_id=scan.id,
        )
        targets.update(row.id for row in rows)
    edges = [(source.id, target, RelationKind.REFERENCES) for target in sorted(targets)]
    if len(edges) == 1:
        record_relation(session, scan.org_id, *edges[0], seen_at=seen)
    else:
        record_relations(session, scan.org_id, edges, seen_at=seen)
    return {
        "info_only": list(sorted(info)[:_MAX_INFO_REFERENCES]),
        "truncated": len(info) > _MAX_INFO_REFERENCES,
    }

"""Receive GitHub events and dispatch durable, debounced repository fetches."""

from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

import structlog
from sqlalchemy import Select, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from attacksurf.domain.assets import AssetError, AssetType
from attacksurf.domain.git_fetch import validate_git_ref
from attacksurf.domain.github_app import GitHubAppError, InstallationStatus, github_repo_asset_value
from attacksurf.domain.jobs import TaskQueue
from attacksurf.domain.scans import JobStatus, ScanStatus, ScanTrigger
from attacksurf.infra.db.models import (
    Asset,
    GitHubInstallation,
    GitHubPendingRescan,
    GitHubWebhookDelivery,
    Job,
    Org,
    Scan,
)
from attacksurf.infra.db.tenancy import get_scoped, scoped
from attacksurf.scanners.profiles import CODE_PROFILE
from attacksurf.services import github_app, repos
from attacksurf.services.audit import audit

log = structlog.get_logger(__name__)
QUIET_PERIOD = timedelta(seconds=60)
_MAX_PER_TICK = 100
_MAX_GITHUB_ID = 2**63 - 1
HANDLED_EVENTS = frozenset({"push", "installation", "installation_repositories"})


class InvalidWebhook(ValueError):
    """Invalid shape for a handled, signed event."""


def _positive_id(value: object) -> int:
    if type(value) is not int or not 0 < value <= _MAX_GITHUB_ID:
        raise InvalidWebhook("Invalid GitHub ID.")
    return value


def _object(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InvalidWebhook("Invalid GitHub event payload.")
    return value


def _optional_string(value: object) -> str | None:
    return value if isinstance(value, str) else None


def receive_event(
    session: Session, event: str, delivery_id: UUID, body: dict[str, Any], *, now: datetime
) -> bool:
    """Claim a signed delivery and commit its effect together."""
    installation = _object(body.get("installation"))
    installation_id = _positive_id(installation.get("id"))
    # The external installation ID is globally unique. All work after routing is tenant scoped.
    row = session.scalars(
        select(GitHubInstallation)
        .where(GitHubInstallation.installation_id == installation_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    if row is None:
        session.rollback()
        return False
    claimed = session.scalar(
        insert(GitHubWebhookDelivery)
        .values(org_id=row.org_id, delivery_id=delivery_id)
        .on_conflict_do_nothing(index_elements=["org_id", "delivery_id"])
        .returning(GitHubWebhookDelivery.id)
    )
    if claimed is None:
        session.rollback()
        return False
    try:
        if event == "push":
            handled = _receive_push(session, row, body, now)
        else:
            handled = _receive_installation(session, row, event, body)
    except InvalidWebhook:
        session.rollback()
        raise
    session.commit()
    return handled


def _linked_assets(org_id: UUID, installation_id: int) -> Select[Asset]:
    return scoped(Asset, org_id).where(
        Asset.type == AssetType.REPO,
        Asset.parent_id.is_(None),
        Asset.details["github"]["installation_id"].as_string() == str(installation_id),
    )


def _receive_push(
    session: Session, row: GitHubInstallation, body: dict[str, Any], now: datetime
) -> bool:
    repository = _object(body.get("repository"))
    repo_id = _positive_id(repository.get("id"))
    branch, full_name = repository.get("default_branch"), repository.get("full_name")
    ref, deleted = body.get("ref"), body.get("deleted")
    if (
        not isinstance(branch, str)
        or not branch
        or not isinstance(full_name, str)
        or not full_name
        or not isinstance(ref, str)
        or not ref
        or not isinstance(deleted, bool)
    ):
        raise InvalidWebhook("Invalid GitHub push payload.")
    if deleted or ref != f"refs/heads/{branch}" or row.status is not InstallationStatus.ACTIVE:
        return False
    try:
        asset_value = github_repo_asset_value(full_name)
        if validate_git_ref(ref) != ref:
            raise InvalidWebhook("Invalid GitHub default branch.")
    except (AssetError, GitHubAppError):
        raise InvalidWebhook("Invalid GitHub repository or default branch.") from None
    asset_id = session.scalar(
        _linked_assets(row.org_id, row.installation_id)
        .where(
            Asset.is_active.is_(True),
            Asset.value == asset_value,
            Asset.details["github"]["repo_id"].as_string() == str(repo_id),
            Asset.details["github"]["verified_by_installation"].as_boolean().is_(True),
        )
        .with_only_columns(Asset.id)
    )
    if asset_id is None:
        return False
    due_at = now + QUIET_PERIOD
    statement = insert(GitHubPendingRescan).values(
        org_id=row.org_id,
        asset_id=asset_id,
        installation_id=row.installation_id,
        ref=ref,
        due_at=due_at,
    )
    session.execute(
        statement.on_conflict_do_update(
            index_elements=["org_id", "asset_id"],
            set_={
                "installation_id": row.installation_id,
                "ref": ref,
                "due_at": func.greatest(GitHubPendingRescan.due_at, due_at),
                "updated_at": func.now(),
            },
        )
    )
    return True


def _receive_installation(
    session: Session, row: GitHubInstallation, event: str, body: dict[str, Any]
) -> bool:
    action = body.get("action")
    if not isinstance(action, str) or not action:
        raise InvalidWebhook("Invalid GitHub installation action.")
    if event == "installation":
        account = _object(body["installation"]).get("account")
        account = account if isinstance(account, dict) else {}
        github_app.apply_installation_event(
            session,
            row,
            action=action,
            account=_optional_string(account.get("login")),
            account_type=_optional_string(account.get("type")),
        )
        return True
    if action != "removed":
        return False
    removed = body.get("repositories_removed")
    if not isinstance(removed, list):
        raise InvalidWebhook("Invalid GitHub repository removal payload.")
    repo_ids = {str(_positive_id(_object(repo).get("id"))) for repo in removed}
    for asset in session.scalars(
        _linked_assets(row.org_id, row.installation_id)
        .where(Asset.details["github"]["repo_id"].as_string().in_(repo_ids))
        .order_by(Asset.id)
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    ):
        asset.details = {
            **asset.details,
            "github": {**asset.details["github"], "verified_by_installation": False},
        }
        audit(
            session,
            row.org_id,
            "github.repo_access_removed",
            actor_id=None,
            target_type="asset",
            target_id=str(asset.id),
        )
        pending = session.scalars(
            scoped(GitHubPendingRescan, row.org_id)
            .where(GitHubPendingRescan.asset_id == asset.id)
            .with_for_update()
        ).one_or_none()
        if pending is not None:
            _clear_pending(session, pending)
    return True


def _clear_pending(session: Session, pending: GitHubPendingRescan) -> None:
    if pending.publish_job_id is None:
        session.delete(pending)
    else:
        pending.due_at = None


def dispatch_due_rescans(
    session: Session, queue: TaskQueue, *, now: datetime, max_starts_per_hour: int
) -> int:
    """Commit each scan before publishing and recover publications on subsequent ticks."""
    candidates = session.execute(
        select(GitHubPendingRescan.org_id, GitHubPendingRescan.id)
        .where(
            or_(GitHubPendingRescan.due_at <= now, GitHubPendingRescan.publish_job_id.is_not(None))
        )
        .order_by(GitHubPendingRescan.updated_at, GitHubPendingRescan.id)
        .limit(_MAX_PER_TICK)
    ).all()
    published = 0
    for org_id, pending_id in candidates:
        _prepare_dispatch(session, org_id, pending_id, now, max_starts_per_hour)
        published += _publish_fetch(session, queue, org_id, pending_id)
    return published


def _lock_pending(session: Session, org_id: UUID, pending_id: UUID) -> GitHubPendingRescan | None:
    return session.scalars(
        scoped(GitHubPendingRescan, org_id)
        .where(GitHubPendingRescan.id == pending_id)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    ).one_or_none()


def _prepare_dispatch(
    session: Session, org_id: UUID, pending_id: UUID, now: datetime, max_starts_per_hour: int
) -> None:
    # Code-scan quotas serialize on the org. A pending row serializes dispatch and push upserts.
    session.execute(select(Org.id).where(Org.id == org_id).with_for_update())
    pending = _lock_pending(session, org_id, pending_id)
    if (
        pending is None
        or pending.publish_job_id is not None
        or pending.due_at is None
        or pending.due_at > now
    ):
        session.rollback()
        return
    asset = get_scoped(session, Asset, pending.asset_id, org_id)
    metadata = asset.details.get("github") if asset is not None else None
    if (
        asset is None
        or not isinstance(metadata, dict)
        or metadata.get("installation_id") != pending.installation_id
        or not github_app.is_repo_verified_by_installation(session, org_id, pending.asset_id)
    ):
        session.delete(pending)
    elif _scan_blocked(session, org_id, asset.id, now, max_starts_per_hour):
        pending.updated_at = now
    else:
        scan, job = repos.record_repo_fetch(
            session, asset, ref=pending.ref, trigger=ScanTrigger.WEBHOOK
        )
        audit(
            session,
            org_id,
            "github.push_scan_requested",
            actor_id=None,
            target_type="scan",
            target_id=str(scan.id),
            details={"asset_id": str(asset.id)},
        )
        pending.publish_job_id = job.id
        pending.due_at = None
    session.commit()


def _scan_blocked(
    session: Session, org_id: UUID, asset_id: UUID, now: datetime, max_starts_per_hour: int
) -> bool:
    active = scoped(Scan, org_id).where(
        Scan.root_asset_id == asset_id, Scan.status.in_((ScanStatus.QUEUED, ScanStatus.RUNNING))
    )
    if session.scalar(select(active.exists())):
        return True
    recent = session.scalar(
        scoped(Scan, org_id)
        .where(Scan.profile == CODE_PROFILE, Scan.created_at > now - timedelta(hours=1))
        .with_only_columns(func.count())
    )
    return (recent or 0) >= max_starts_per_hour


def _publish_fetch(session: Session, queue: TaskQueue, org_id: UUID, pending_id: UUID) -> bool:
    pending = _lock_pending(session, org_id, pending_id)
    if pending is None or pending.publish_job_id is None:
        session.rollback()
        return False
    job = get_scoped(session, Job, pending.publish_job_id, org_id)
    published = False
    if job is not None and job.attempts == 0 and job.status is JobStatus.QUEUED:
        try:
            queue.enqueue(repos.REPO_FETCH_TASK, org_id=org_id, job_id=job.id)
        except Exception as exc:
            log.warning("github fetch publication failed", error=type(exc).__name__)
            pending.updated_at = func.now()
            session.commit()
            return False
        published = True
    pending.publish_job_id = None
    if pending.due_at is None:
        session.delete(pending)
    session.commit()
    return published

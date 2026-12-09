"""GitHub App connection, installation lifecycle, repository import, and per-job token seam (#90).

Installation access tokens are minted on demand in memory and NEVER stored in PostgreSQL,
Redis, sessions, logs, or `Job.error`.

Per-job fetch seam for #91:
    Call `mint_repo_fetch_token(session, client, org_id=..., asset_id=...)` right before
    fetching a GitHub App repository in `worker-fetch`. It verifies tenant ownership of the
    active `repo` asset and its `ACTIVE` `GitHubInstallation`, mints a single-repository
    `contents: read` installation token via `api.github.com`, and returns `RepoFetchCredentials`
    in memory only. If GitHub reports the installation uninstalled or suspended, the row is
    updated in the database and `GitHubInstallationRevoked` is raised.
"""

from base64 import b64encode
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from attacksurf.domain.assets import AssetError, AssetSource, AssetType
from attacksurf.domain.git_fetch import GitFetchError, GitFetchTransientError
from attacksurf.domain.github_app import (
    MAX_GITHUB_ACCOUNT_LENGTH,
    MAX_GITHUB_ACCOUNT_TYPE_LENGTH,
    MAX_SELECTED_REPOS_PER_IMPORT,
    GitHubApiError,
    GitHubAppClient,
    GitHubAppError,
    GitHubInstallationConflict,
    GitHubInstallationNotFound,
    GitHubInstallationRevoked,
    GitHubInstallationUnauthorized,
    ImportReposResult,
    InstallationStatus,
    InstallationView,
    RepoFetchCredentials,
    SelectableRepository,
    github_install_url,
    github_repo_asset_value,
)
from attacksurf.domain.scanners import AssetRef
from attacksurf.infra.db.models import Asset, GitHubInstallation
from attacksurf.infra.db.tenancy import get_scoped, scoped
from attacksurf.services.assets import record_asset
from attacksurf.services.audit import audit

_REPO_FETCH_PERMISSIONS = {"contents": "read"}
_REPO_LIST_PERMISSIONS = {"metadata": "read"}


def start_installation(client: GitHubAppClient, *, state: str) -> str:
    """Resolve the configured GitHub App's slug via `api.github.com` and build its install URL."""
    info = client.get_app()
    return github_install_url(info.slug, state)


def complete_installation(
    session: Session,
    client: GitHubAppClient,
    *,
    org_id: UUID,
    installation_id: int,
    oauth_code: str,
    actor_id: UUID | None,
) -> InstallationView:
    """Verify caller's GitHub user access to `installation_id` via OAuth and bind it to `org_id`.

    Exchanges the one-time OAuth `oauth_code` for an ephemeral user token (never stored),
    verifies the authenticated GitHub user can access `installation_id` via
    `GET /user/installations`, then verifies installation metadata and commits.
    Raises `GitHubInstallationUnauthorized` if the caller's GitHub user cannot access the
    installation, or `GitHubInstallationConflict` if already bound to another org.
    """
    if installation_id <= 0:
        raise GitHubAppError("Invalid GitHub installation ID.")
    user_token = client.exchange_oauth_code(oauth_code)
    if not client.user_has_installation(user_token, installation_id):
        raise GitHubInstallationUnauthorized(
            "Your GitHub account does not have access to this installation."
        )
    meta = client.get_installation(installation_id)
    if not client.user_is_installation_admin(user_token, meta):
        raise GitHubInstallationUnauthorized(
            "You must own the GitHub account or be an active organization admin "
            "to connect this installation."
        )
    status = InstallationStatus.SUSPENDED if meta.suspended else InstallationStatus.ACTIVE
    existing = session.scalars(
        select(GitHubInstallation).where(GitHubInstallation.installation_id == meta.installation_id)
    ).one_or_none()
    if existing is not None:
        if existing.org_id != org_id:
            raise GitHubInstallationConflict(
                "This GitHub App installation is already connected to another organization."
            )
        existing.account = meta.account_login
        existing.account_type = meta.account_type
        existing.status = status
        existing.uninstalled_at = None
        row = existing
    else:
        row = GitHubInstallation(
            org_id=org_id,
            installation_id=meta.installation_id,
            account=meta.account_login,
            account_type=meta.account_type,
            status=status,
            uninstalled_at=None,
        )
        session.add(row)
        try:
            session.flush()
        except IntegrityError:
            session.rollback()
            raise GitHubInstallationConflict(
                "This GitHub App installation is already connected to another organization."
            ) from None
    audit(
        session,
        org_id,
        "github.installation_connected",
        actor_id=actor_id,
        target_type="github_installation",
        target_id=str(row.id),
        details={
            "installation_id": row.installation_id,
            "account": row.account,
            "account_type": row.account_type,
            "status": row.status.value,
        },
    )
    session.commit()
    session.refresh(row)
    return _to_view(row)


def list_installations(session: Session, org_id: UUID) -> tuple[InstallationView, ...]:
    """Return this organization's GitHub App installations (newest first)."""
    rows = session.scalars(
        scoped(GitHubInstallation, org_id).order_by(GitHubInstallation.created_at.desc())
    ).all()
    return tuple(_to_view(row) for row in rows)


def get_installation(session: Session, org_id: UUID, installation_pk: UUID) -> InstallationView:
    """Return one tenant-scoped installation, or raise `GitHubInstallationNotFound`."""
    row = get_scoped(session, GitHubInstallation, installation_pk, org_id)
    if row is None:
        raise GitHubInstallationNotFound("GitHub installation not found.")
    return _to_view(row)


def list_installation_repositories(
    session: Session,
    client: GitHubAppClient,
    *,
    org_id: UUID,
    installation_pk: UUID,
) -> tuple[InstallationView, tuple[SelectableRepository, ...]]:
    """List repositories accessible to one active installation, marking already-imported ones.

    Mints an ephemeral installation token in memory, queries `api.github.com`, and discards
    the token before returning.
    """
    row = _require_active_installation(session, org_id, installation_pk)
    view = _to_view(row)
    gh_installation_id = row.installation_id
    # Release any DB transaction before outbound network I/O.
    session.rollback()
    try:
        token = client.mint_installation_token(
            gh_installation_id, permissions=_REPO_LIST_PERMISSIONS
        )
        repos = client.list_installation_repositories(token)
    except GitHubInstallationRevoked as exc:
        _reconcile_revoked(session, org_id, installation_pk, suspended=exc.suspended)
        raise

    existing_values = set(
        session.scalars(
            scoped(Asset, org_id)
            .where(Asset.type == AssetType.REPO, Asset.is_active.is_(True))
            .with_only_columns(Asset.value)
        ).all()
    )
    items: list[SelectableRepository] = []
    for repo in repos:
        try:
            asset_value = github_repo_asset_value(repo.full_name)
        except (AssetError, GitHubAppError, ValueError):
            continue
        items.append(
            SelectableRepository(
                repo_id=repo.repo_id,
                full_name=repo.full_name,
                asset_value=asset_value,
                default_branch=repo.default_branch,
                private=repo.private,
                archived=repo.archived,
                already_imported=asset_value in existing_values,
            )
        )
    items.sort(key=lambda item: item.full_name.casefold())
    return view, tuple(items)


def import_repositories(
    session: Session,
    client: GitHubAppClient,
    *,
    org_id: UUID,
    installation_pk: UUID,
    selected_full_names: Sequence[str],
    actor_id: UUID | None,
) -> ImportReposResult:
    """Import admin-selected repositories from an active GitHub App installation as `repo` assets.

    Every selected repository is verified against the installation's live accessible list from
    GitHub before being recorded, preventing an org from claiming repositories outside its own
    installation. Commits once with an audit entry.
    """
    requested = _dedupe_repo_names(selected_full_names)
    if not requested:
        raise GitHubAppError("Select at least one repository to import.")
    if len(requested) > MAX_SELECTED_REPOS_PER_IMPORT:
        raise GitHubAppError(
            f"You can import at most {MAX_SELECTED_REPOS_PER_IMPORT} repositories at once."
        )

    row = _require_active_installation(session, org_id, installation_pk)
    gh_installation_id = row.installation_id
    session.rollback()
    try:
        token = client.mint_installation_token(
            gh_installation_id, permissions=_REPO_LIST_PERMISSIONS
        )
        accessible = client.list_installation_repositories(token)
    except GitHubInstallationRevoked as exc:
        _reconcile_revoked(session, org_id, installation_pk, suspended=exc.suspended)
        raise

    by_lower = {repo.full_name.lower(): repo for repo in accessible}
    matched = []
    for name in requested:
        repo = by_lower.get(name.lower())
        if repo is None:
            raise GitHubAppError(
                "One or more selected repositories are not accessible by this installation."
            )
        matched.append(repo)

    # Re-confirm the installation is still active before writing assets.
    row = _require_active_installation(session, org_id, installation_pk)
    imported: list[str] = []
    reactivated: list[str] = []
    already_active: list[str] = []
    for repo in matched:
        try:
            asset_value = github_repo_asset_value(repo.full_name)
        except AssetError as exc:
            raise GitHubAppError(
                "One or more selected repositories have names that cannot be imported."
            ) from exc
        existing = session.scalars(
            scoped(Asset, org_id).where(Asset.type == AssetType.REPO, Asset.value == asset_value)
        ).one_or_none()
        if existing is None:
            imported.append(asset_value)
        elif not existing.is_active:
            reactivated.append(asset_value)
        else:
            already_active.append(asset_value)

        asset = record_asset(session, org_id, AssetType.REPO, asset_value, source=AssetSource.USER)
        asset.details = {
            **asset.details,
            "github": {
                "installation_db_id": str(row.id),
                "installation_id": row.installation_id,
                "repo_id": repo.repo_id,
                "full_name": repo.full_name,
                "default_branch": repo.default_branch,
                "private": repo.private,
                "verified_by_installation": True,
            },
        }

    audit(
        session,
        org_id,
        "github.repos_imported",
        actor_id=actor_id,
        target_type="github_installation",
        target_id=str(row.id),
        details={
            "installation_id": row.installation_id,
            "imported": imported,
            "reactivated": reactivated,
            "already_active": already_active,
        },
    )
    session.commit()
    return ImportReposResult(
        imported=tuple(imported),
        reactivated=tuple(reactivated),
        already_active=tuple(already_active),
    )


def mint_repo_fetch_token(
    session: Session,
    client: GitHubAppClient,
    *,
    org_id: UUID,
    asset_id: UUID,
) -> RepoFetchCredentials:
    """Mint a per-job, single-repository `contents: read` installation token (never stored).

    This is the service seam that the #91 fetch worker calls per fetch job. It verifies that:
    1. `asset_id` belongs to `org_id`, is active, has type `repo`, and carries GitHub metadata.
    2. The referenced `GitHubInstallation` belongs to `org_id` and is `ACTIVE`.
    3. The minted token is scoped to that single repository with `contents: read` and returned
       in memory only (masked in `__repr__`/`__str__`, never written to DB, cache, or logs).
    """
    asset = get_scoped(session, Asset, asset_id, org_id)
    if asset is None or asset.type is not AssetType.REPO or not asset.is_active:
        raise GitHubInstallationNotFound("GitHub repository asset not found.")
    gh_meta = asset.details.get("github") if isinstance(asset.details, dict) else None
    if not isinstance(gh_meta, dict):
        raise GitHubInstallationNotFound("Repository is not linked to a GitHub App installation.")
    gh_installation_id = gh_meta.get("installation_id")
    full_name = gh_meta.get("full_name")
    repo_id = gh_meta.get("repo_id")
    default_branch = gh_meta.get("default_branch") or "main"
    if (
        not isinstance(gh_installation_id, int)
        or isinstance(gh_installation_id, bool)
        or gh_installation_id <= 0
        or not isinstance(repo_id, int)
        or isinstance(repo_id, bool)
        or repo_id <= 0
        or gh_meta.get("verified_by_installation") is not True
        or not isinstance(full_name, str)
        or "/" not in full_name
        or not isinstance(default_branch, str)
    ):
        raise GitHubInstallationNotFound("Repository has incomplete GitHub App metadata.")

    installation = session.scalars(
        scoped(GitHubInstallation, org_id).where(
            GitHubInstallation.installation_id == gh_installation_id
        )
    ).one_or_none()
    if installation is None:
        raise GitHubInstallationNotFound("GitHub installation not found.")
    if installation.status is not InstallationStatus.ACTIVE:
        raise GitHubInstallationRevoked(
            "This GitHub App installation is no longer active.",
            suspended=installation.status is InstallationStatus.SUSPENDED,
        )
    installation_pk = installation.id
    # Release DB transaction before network call.
    session.rollback()
    try:
        token = client.mint_installation_token(
            gh_installation_id,
            repository_ids=(repo_id,),
            permissions=_REPO_FETCH_PERMISSIONS,
        )
    except GitHubInstallationRevoked as exc:
        _reconcile_revoked(session, org_id, installation_pk, suspended=exc.suspended)
        raise
    return RepoFetchCredentials(
        token=token,
        installation_id=gh_installation_id,
        full_name=full_name,
        default_branch=default_branch,
    )


def is_repo_verified_by_installation(session: Session, org_id: UUID, asset_id: UUID) -> bool:
    """True when `asset_id` is an active repo linked to an `ACTIVE` installation of `org_id`."""
    asset = get_scoped(session, Asset, asset_id, org_id)
    if asset is None or asset.type is not AssetType.REPO or not asset.is_active:
        return False
    gh_meta = asset.details.get("github") if isinstance(asset.details, dict) else None
    if not isinstance(gh_meta, dict) or not gh_meta.get("verified_by_installation"):
        return False
    gh_installation_id = gh_meta.get("installation_id")
    if (
        not isinstance(gh_installation_id, int)
        or isinstance(gh_installation_id, bool)
        or gh_installation_id <= 0
    ):
        return False
    installation = session.scalars(
        scoped(GitHubInstallation, org_id).where(
            GitHubInstallation.installation_id == gh_installation_id,
            GitHubInstallation.status == InstallationStatus.ACTIVE,
        )
    ).one_or_none()
    return installation is not None


def disconnect_installation(
    session: Session,
    *,
    org_id: UUID,
    installation_pk: UUID,
    actor_id: UUID | None,
) -> InstallationView:
    """Mark one organization's installation uninstalled (idempotent), audit, and commit."""
    row = get_scoped(session, GitHubInstallation, installation_pk, org_id)
    if row is None:
        raise GitHubInstallationNotFound("GitHub installation not found.")
    if row.status is not InstallationStatus.UNINSTALLED:
        row.status = InstallationStatus.UNINSTALLED
        row.uninstalled_at = datetime.now(UTC)
        audit(
            session,
            org_id,
            "github.installation_disconnected",
            actor_id=actor_id,
            target_type="github_installation",
            target_id=str(row.id),
            details={"installation_id": row.installation_id, "account": row.account},
        )
        session.commit()
        session.refresh(row)
    return _to_view(row)


def handle_installation_event(
    session: Session,
    *,
    action: str,
    installation_id: int,
    account: str | None = None,
    account_type: str | None = None,
) -> InstallationView | None:
    """Process a GitHub `installation` webhook event (`deleted`, `suspend`, `unsuspend`).

    Returns the updated `InstallationView`, or `None` when `installation_id` is not registered
    on this instance. Audits in the installation's owning org and commits once.
    """
    if installation_id <= 0:
        return None
    row = session.scalars(
        select(GitHubInstallation).where(GitHubInstallation.installation_id == installation_id)
    ).one_or_none()
    if row is None:
        return None

    apply_installation_event(
        session, row, action=action, account=account, account_type=account_type
    )
    session.commit()
    return _to_view(row)


def apply_installation_event(
    session: Session,
    row: GitHubInstallation,
    *,
    action: str,
    account: str | None,
    account_type: str | None,
) -> None:
    """Apply a lifecycle event without committing the caller's delivery claim."""
    _sync_installation_account(row, account=account, account_type=account_type)
    audit_action = _apply_installation_action(row, action)
    if audit_action is not None:
        audit(
            session,
            row.org_id,
            audit_action,
            actor_id=None,
            target_type="github_installation",
            target_id=str(row.id),
            details={"installation_id": row.installation_id, "account": row.account},
        )


def _sync_installation_account(
    row: GitHubInstallation, *, account: str | None, account_type: str | None
) -> bool:
    changed = False
    if account and account.strip():
        cleaned = account.strip()[:MAX_GITHUB_ACCOUNT_LENGTH]
        if cleaned != row.account:
            row.account = cleaned
            changed = True
    if account_type and account_type.strip():
        cleaned_type = account_type.strip()[:MAX_GITHUB_ACCOUNT_TYPE_LENGTH]
        if cleaned_type != row.account_type:
            row.account_type = cleaned_type
            changed = True
    return changed


def _apply_installation_action(row: GitHubInstallation, action: str) -> str | None:
    if action == "deleted" and row.status is not InstallationStatus.UNINSTALLED:
        row.status = InstallationStatus.UNINSTALLED
        row.uninstalled_at = datetime.now(UTC)
        return "github.installation_uninstalled"
    if action == "suspend" and row.status is InstallationStatus.ACTIVE:
        row.status = InstallationStatus.SUSPENDED
        return "github.installation_suspended"
    if action == "unsuspend" and row.status is InstallationStatus.SUSPENDED:
        row.status = InstallationStatus.ACTIVE
        return "github.installation_unsuspended"
    return None


def _require_active_installation(
    session: Session, org_id: UUID, installation_pk: UUID
) -> GitHubInstallation:
    row = get_scoped(session, GitHubInstallation, installation_pk, org_id)
    if row is None:
        raise GitHubInstallationNotFound("GitHub installation not found.")
    if row.status is not InstallationStatus.ACTIVE:
        raise GitHubInstallationRevoked(
            "This GitHub App installation is no longer active.",
            suspended=row.status is InstallationStatus.SUSPENDED,
        )
    return row


def _reconcile_revoked(
    session: Session, org_id: UUID, installation_pk: UUID, *, suspended: bool
) -> None:
    row = get_scoped(session, GitHubInstallation, installation_pk, org_id)
    if row is None:
        return
    if suspended:
        if row.status is InstallationStatus.ACTIVE:
            row.status = InstallationStatus.SUSPENDED
            audit(
                session,
                org_id,
                "github.installation_suspended",
                actor_id=None,
                target_type="github_installation",
                target_id=str(row.id),
                details={"installation_id": row.installation_id, "source": "api_403"},
            )
            session.commit()
    elif row.status is not InstallationStatus.UNINSTALLED:
        row.status = InstallationStatus.UNINSTALLED
        row.uninstalled_at = datetime.now(UTC)
        audit(
            session,
            org_id,
            "github.installation_uninstalled",
            actor_id=None,
            target_type="github_installation",
            target_id=str(row.id),
            details={"installation_id": row.installation_id, "source": "api_404"},
        )
        session.commit()


def _dedupe_repo_names(names: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in names:
        cleaned = raw.strip()
        if not cleaned:
            continue
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            out.append(cleaned)
    return out


def _to_view(row: GitHubInstallation) -> InstallationView:
    return InstallationView(
        id=row.id,
        installation_id=row.installation_id,
        account=row.account,
        account_type=row.account_type,
        status=row.status,
        created_at=row.created_at,
        updated_at=row.updated_at,
        uninstalled_at=row.uninstalled_at,
    )


def repo_fetch_authorization(
    session: Session,
    build_client: Callable[[], GitHubAppClient],
    org_id: UUID,
    asset_id: UUID,
    target: AssetRef,
) -> str | None:
    """Supply credentials for a linked asset, checking the path before minting."""
    asset = get_scoped(session, Asset, asset_id, org_id)
    if asset is None or asset.value != target.value or not asset.is_active:
        raise GitFetchError("Repository asset is unavailable.")
    metadata = asset.details.get("github")
    if metadata is None:
        session.rollback()
        return None
    try:
        if (
            not isinstance(metadata, dict)
            or not isinstance(full_name := metadata.get("full_name"), str)
            or github_repo_asset_value(full_name) != target.value
        ):
            raise GitFetchError("GitHub App repository path does not match the fetch target.")
        client = build_client()
        try:
            credentials = mint_repo_fetch_token(session, client, org_id=org_id, asset_id=asset_id)
        finally:
            client.close()
    except GitHubApiError:
        raise GitFetchTransientError("GitHub App token request failed.") from None
    except (AssetError, GitHubAppError):
        raise GitFetchError("GitHub App repository access is unavailable.") from None
    encoded = b64encode(f"x-access-token:{credentials.token.token}".encode()).decode("ascii")
    return f"Basic {encoded}"

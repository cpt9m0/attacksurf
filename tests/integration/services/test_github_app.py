"""Integration tests for `services.github_app` against real Postgres with fixture-backed API."""

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy.orm import Session

from attacksurf.domain.assets import AssetType
from attacksurf.domain.github_app import (
    GitHubApiError,
    GitHubAppError,
    GitHubAppInfo,
    GitHubInstallationConflict,
    GitHubInstallationMeta,
    GitHubInstallationNotFound,
    GitHubInstallationRevoked,
    GitHubInstallationUnauthorized,
    GitHubRepository,
    InstallationStatus,
    InstallationToken,
    OAuthUserToken,
)
from attacksurf.infra.db.models import Asset, AuditLog, GitHubInstallation, Org, User
from attacksurf.infra.db.tenancy import scoped
from attacksurf.services import github_app as github_app_service


class FakeGitHubAppClient:
    """In-memory GitHubAppClient backed by fixture data; never touches the network."""

    def __init__(
        self,
        *,
        app_slug: str = "attacksurf-dev",
        installations: dict[int, GitHubInstallationMeta] | None = None,
        repos_by_installation: dict[int, tuple[GitHubRepository, ...]] | None = None,
        revoked_installations: dict[int, bool] | None = None,
        user_installations_by_code: dict[str, set[int]] | None = None,
        admin_installations_by_code: dict[str, set[int]] | None = None,
        rate_limited_installations: set[int] | None = None,
    ) -> None:
        self.app_slug = app_slug
        self.installations = installations or {
            424242: GitHubInstallationMeta(
                installation_id=424242,
                account_login="acme-corp",
                account_type="Organization",
            )
        }
        self.repos_by_installation = repos_by_installation or {
            424242: (
                GitHubRepository(
                    repo_id=50001,
                    full_name="acme-corp/payments-api",
                    default_branch="main",
                    private=True,
                    archived=False,
                ),
                GitHubRepository(
                    repo_id=50002,
                    full_name="acme-corp/marketing-site",
                    default_branch="master",
                    private=False,
                    archived=False,
                ),
            )
        }
        self.revoked_installations = revoked_installations or {}
        self.user_installations_by_code = user_installations_by_code or {
            "valid-oauth-code": set(self.installations),
        }
        self.admin_installations_by_code = (
            admin_installations_by_code
            if admin_installations_by_code is not None
            else self.user_installations_by_code
        )
        self.rate_limited_installations = rate_limited_installations or set()
        self.minted_calls: list[tuple[int, tuple[str, ...] | None, dict[str, str] | None]] = []
        self._counter = 0

    def get_app(self) -> GitHubAppInfo:
        return GitHubAppInfo(app_id=987654, slug=self.app_slug, name="attacksurf Dev")

    def exchange_oauth_code(self, code: str) -> OAuthUserToken:
        if code not in self.user_installations_by_code:
            raise GitHubInstallationUnauthorized("Invalid OAuth code.")
        return OAuthUserToken(token=f"user-oauth:{code}")

    def user_has_installation(self, user_token: OAuthUserToken, installation_id: int) -> bool:
        code = user_token.token.removeprefix("user-oauth:")
        return installation_id in self.user_installations_by_code.get(code, set())

    def user_is_installation_admin(
        self, user_token: OAuthUserToken, meta: GitHubInstallationMeta
    ) -> bool:
        code = user_token.token.removeprefix("user-oauth:")
        return meta.installation_id in self.admin_installations_by_code.get(code, set())

    def get_installation(self, installation_id: int) -> GitHubInstallationMeta:
        if installation_id in self.revoked_installations:
            raise GitHubInstallationRevoked(
                "Uninstalled", suspended=self.revoked_installations[installation_id]
            )
        meta = self.installations.get(installation_id)
        if meta is None:
            raise GitHubInstallationRevoked("Not found")
        return meta

    def mint_installation_token(
        self,
        installation_id: int,
        *,
        repositories: Sequence[str] | None = None,
        permissions: Mapping[str, str] | None = None,
    ) -> InstallationToken:
        self.minted_calls.append(
            (
                installation_id,
                tuple(repositories) if repositories is not None else None,
                dict(permissions) if permissions is not None else None,
            )
        )
        if installation_id in self.rate_limited_installations:
            raise GitHubApiError("GitHub API rate limit exceeded. Try again later.")
        if installation_id in self.revoked_installations:
            raise GitHubInstallationRevoked(
                "Revoked", suspended=self.revoked_installations[installation_id]
            )
        self._counter += 1
        return InstallationToken(
            token=f"ephemeral-token-{installation_id}-{self._counter}",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )

    def list_installation_repositories(
        self, token: InstallationToken
    ) -> tuple[GitHubRepository, ...]:
        parts = token.token.split("-")
        inst_id = int(parts[2])
        return self.repos_by_installation.get(inst_id, ())

    def close(self) -> None:
        pass


@pytest.fixture
def orgs_and_user(db_session: Session) -> tuple[Org, Org, User]:
    acme = Org(name="Acme", slug="acme")
    globex = Org(name="Globex", slug="globex")
    user = User(email="admin@acme.example", password_hash="x")
    db_session.add_all([acme, globex, user])
    db_session.commit()
    return acme, globex, user


def test_complete_installation_binds_to_org_and_rejects_cross_org_hijack(
    db_session: Session, orgs_and_user: tuple[Org, Org, User]
) -> None:
    acme, globex, user = orgs_and_user
    client = FakeGitHubAppClient()

    view = github_app_service.complete_installation(
        db_session,
        client,
        org_id=acme.id,
        installation_id=424242,
        oauth_code="valid-oauth-code",
        actor_id=user.id,
    )

    assert view.installation_id == 424242
    assert view.account == "acme-corp"
    assert view.status is InstallationStatus.ACTIVE
    assert len(github_app_service.list_installations(db_session, acme.id)) == 1
    assert github_app_service.list_installations(db_session, globex.id) == ()

    # Another org attempting to claim the same installation_id must fail with conflict.
    with pytest.raises(GitHubInstallationConflict):
        github_app_service.complete_installation(
            db_session,
            client,
            org_id=globex.id,
            installation_id=424242,
            oauth_code="valid-oauth-code",
            actor_id=user.id,
        )

    # Tenant-scoped lookup hides org A's installation from org B.
    with pytest.raises(GitHubInstallationNotFound):
        github_app_service.get_installation(db_session, globex.id, view.id)


def test_complete_installation_rejects_unlinked_installation_caller_cannot_access(
    db_session: Session, orgs_and_user: tuple[Org, Org, User]
) -> None:
    acme, _, user = orgs_and_user
    client = FakeGitHubAppClient(user_installations_by_code={"attacker-code": {999999}})

    with pytest.raises(GitHubInstallationUnauthorized):
        github_app_service.complete_installation(
            db_session,
            client,
            org_id=acme.id,
            installation_id=424242,
            oauth_code="attacker-code",
            actor_id=user.id,
        )

    assert github_app_service.list_installations(db_session, acme.id) == ()


def test_complete_installation_rejects_single_repo_collaborator_without_installation_admin(
    db_session: Session, orgs_and_user: tuple[Org, Org, User]
) -> None:
    acme, _, user = orgs_and_user
    # Collaborator appears in /user/installations for 424242, but is NOT an installation admin.
    client = FakeGitHubAppClient(
        user_installations_by_code={"collaborator-code": {424242}},
        admin_installations_by_code={"collaborator-code": set()},
    )

    with pytest.raises(GitHubInstallationUnauthorized, match="active organization admin"):
        github_app_service.complete_installation(
            db_session,
            client,
            org_id=acme.id,
            installation_id=424242,
            oauth_code="collaborator-code",
            actor_id=user.id,
        )

    assert github_app_service.list_installations(db_session, acme.id) == ()


def test_import_repositories_creates_verified_repo_assets_and_rejects_unauthorized_repos(
    db_session: Session, orgs_and_user: tuple[Org, Org, User]
) -> None:
    acme, globex, user = orgs_and_user
    client = FakeGitHubAppClient()
    inst = github_app_service.complete_installation(
        db_session,
        client,
        org_id=acme.id,
        installation_id=424242,
        oauth_code="valid-oauth-code",
        actor_id=user.id,
    )

    # Selecting a repo outside the installation's accessible list is refused (all-or-nothing).
    with pytest.raises(GitHubAppError, match="not accessible"):
        github_app_service.import_repositories(
            db_session,
            client,
            org_id=acme.id,
            installation_pk=inst.id,
            selected_full_names=["acme-corp/payments-api", "other-org/secret-repo"],
            actor_id=user.id,
        )
    assert db_session.scalars(scoped(Asset, acme.id)).all() == []

    # Importing accessible repos creates normalized `repo` assets verified by installation.
    result = github_app_service.import_repositories(
        db_session,
        client,
        org_id=acme.id,
        installation_pk=inst.id,
        selected_full_names=["acme-corp/payments-api"],
        actor_id=user.id,
    )
    assert result.imported == ("github.com/acme-corp/payments-api",)
    assert result.reactivated == ()
    assert result.already_active == ()

    asset = db_session.scalars(scoped(Asset, acme.id).where(Asset.type == AssetType.REPO)).one()
    assert asset.value == "github.com/acme-corp/payments-api"
    assert asset.details["github"]["installation_id"] == 424242
    assert asset.details["github"]["verified_by_installation"] is True
    assert "token" not in str(asset.details)
    assert github_app_service.is_repo_verified_by_installation(db_session, acme.id, asset.id)
    assert not github_app_service.is_repo_verified_by_installation(db_session, globex.id, asset.id)

    # Listing repos now reflects that payments-api is already imported.
    _, repos = github_app_service.list_installation_repositories(
        db_session, client, org_id=acme.id, installation_pk=inst.id
    )
    by_name = {r.full_name: r for r in repos}
    assert by_name["acme-corp/payments-api"].already_imported is True
    assert by_name["acme-corp/marketing-site"].already_imported is False


def test_mint_repo_fetch_token_mints_scoped_ephemeral_token_per_job_and_never_stores_it(
    db_session: Session, orgs_and_user: tuple[Org, Org, User]
) -> None:
    acme, globex, user = orgs_and_user
    client = FakeGitHubAppClient()
    inst = github_app_service.complete_installation(
        db_session,
        client,
        org_id=acme.id,
        installation_id=424242,
        oauth_code="valid-oauth-code",
        actor_id=user.id,
    )
    github_app_service.import_repositories(
        db_session,
        client,
        org_id=acme.id,
        installation_pk=inst.id,
        selected_full_names=["acme-corp/payments-api"],
        actor_id=user.id,
    )
    asset = db_session.scalars(scoped(Asset, acme.id).where(Asset.type == AssetType.REPO)).one()

    creds_1 = github_app_service.mint_repo_fetch_token(
        db_session, client, org_id=acme.id, asset_id=asset.id
    )
    creds_2 = github_app_service.mint_repo_fetch_token(
        db_session, client, org_id=acme.id, asset_id=asset.id
    )

    assert creds_1.installation_id == 424242
    assert creds_1.full_name == "acme-corp/payments-api"
    assert creds_1.default_branch == "main"
    # Fresh token minted per job, scoped to one repository with read-only contents permission.
    assert creds_1.token.token != creds_2.token.token
    assert client.minted_calls[-1] == (424242, ("payments-api",), {"contents": "read"})
    # Never stored in audit logs or asset details.
    audits = db_session.scalars(scoped(AuditLog, acme.id)).all()
    assert creds_1.token.token not in str([a.details for a in audits])
    assert creds_1.token.token not in repr(creds_1)

    # Another org cannot mint a token for org A's repo asset.
    with pytest.raises(GitHubInstallationNotFound):
        github_app_service.mint_repo_fetch_token(
            db_session, client, org_id=globex.id, asset_id=asset.id
        )


def test_uninstall_event_and_api_404_revoke_installation_and_verification(
    db_session: Session, orgs_and_user: tuple[Org, Org, User]
) -> None:
    acme, _, user = orgs_and_user
    client = FakeGitHubAppClient()
    inst = github_app_service.complete_installation(
        db_session,
        client,
        org_id=acme.id,
        installation_id=424242,
        oauth_code="valid-oauth-code",
        actor_id=user.id,
    )
    github_app_service.import_repositories(
        db_session,
        client,
        org_id=acme.id,
        installation_pk=inst.id,
        selected_full_names=["acme-corp/payments-api"],
        actor_id=user.id,
    )
    asset = db_session.scalars(scoped(Asset, acme.id).where(Asset.type == AssetType.REPO)).one()

    # Suspend -> unsuspend -> deleted webhook lifecycle.
    suspended = github_app_service.handle_installation_event(
        db_session, action="suspend", installation_id=424242
    )
    assert suspended is not None
    assert suspended.status is InstallationStatus.SUSPENDED
    assert not github_app_service.is_repo_verified_by_installation(db_session, acme.id, asset.id)

    with pytest.raises(GitHubInstallationRevoked):
        github_app_service.mint_repo_fetch_token(
            db_session, client, org_id=acme.id, asset_id=asset.id
        )

    unsuspended = github_app_service.handle_installation_event(
        db_session, action="unsuspend", installation_id=424242
    )
    assert unsuspended is not None
    assert unsuspended.status is InstallationStatus.ACTIVE
    assert github_app_service.is_repo_verified_by_installation(db_session, acme.id, asset.id)

    deleted = github_app_service.handle_installation_event(
        db_session, action="deleted", installation_id=424242
    )
    assert deleted is not None
    assert deleted.status is InstallationStatus.UNINSTALLED
    assert deleted.uninstalled_at is not None
    assert not github_app_service.is_repo_verified_by_installation(db_session, acme.id, asset.id)

    # Unknown installation ID is ignored cleanly.
    assert (
        github_app_service.handle_installation_event(
            db_session, action="deleted", installation_id=999999
        )
        is None
    )


def test_api_404_during_token_mint_marks_installation_uninstalled(
    db_session: Session, orgs_and_user: tuple[Org, Org, User]
) -> None:
    acme, _, user = orgs_and_user
    client = FakeGitHubAppClient()
    inst = github_app_service.complete_installation(
        db_session,
        client,
        org_id=acme.id,
        installation_id=424242,
        oauth_code="valid-oauth-code",
        actor_id=user.id,
    )
    github_app_service.import_repositories(
        db_session,
        client,
        org_id=acme.id,
        installation_pk=inst.id,
        selected_full_names=["acme-corp/payments-api"],
        actor_id=user.id,
    )
    asset_id: UUID = db_session.scalars(
        scoped(Asset, acme.id).where(Asset.type == AssetType.REPO).with_only_columns(Asset.id)
    ).one()

    # Rate-limit errors must NEVER mark the installation suspended.
    client.rate_limited_installations.add(424242)
    with pytest.raises(GitHubApiError, match="rate limit"):
        github_app_service.mint_repo_fetch_token(
            db_session, client, org_id=acme.id, asset_id=asset_id
        )
    assert db_session.get_one(GitHubInstallation, inst.id).status is InstallationStatus.ACTIVE
    client.rate_limited_installations.clear()

    client.revoked_installations[424242] = False  # simulate GitHub 404 (uninstalled out-of-band)
    with pytest.raises(GitHubInstallationRevoked):
        github_app_service.mint_repo_fetch_token(
            db_session, client, org_id=acme.id, asset_id=asset_id
        )

    reloaded = db_session.get_one(GitHubInstallation, inst.id)
    assert reloaded.status is InstallationStatus.UNINSTALLED
    assert reloaded.uninstalled_at is not None


def test_list_repositories_skips_dot_github_repo_without_failing_picker(
    db_session: Session, orgs_and_user: tuple[Org, Org, User]
) -> None:
    acme, _, user = orgs_and_user
    client = FakeGitHubAppClient(
        repos_by_installation={
            424242: (
                GitHubRepository(
                    repo_id=50000,
                    full_name="acme-corp/.github",
                    default_branch="main",
                    private=False,
                    archived=False,
                ),
                GitHubRepository(
                    repo_id=50001,
                    full_name="acme-corp/payments-api",
                    default_branch="main",
                    private=True,
                    archived=False,
                ),
            )
        }
    )
    inst = github_app_service.complete_installation(
        db_session,
        client,
        org_id=acme.id,
        installation_id=424242,
        oauth_code="valid-oauth-code",
        actor_id=user.id,
    )

    _, repos = github_app_service.list_installation_repositories(
        db_session, client, org_id=acme.id, installation_pk=inst.id
    )
    assert [r.full_name for r in repos] == ["acme-corp/payments-api"]

    with pytest.raises(GitHubAppError, match="cannot be imported"):
        github_app_service.import_repositories(
            db_session,
            client,
            org_id=acme.id,
            installation_pk=inst.id,
            selected_full_names=["acme-corp/.github"],
            actor_id=user.id,
        )

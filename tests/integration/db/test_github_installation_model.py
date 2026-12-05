"""Database model and constraint tests for `GitHubInstallation` (#90)."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from attacksurf.domain.github_app import InstallationStatus
from attacksurf.infra.db.models import GitHubInstallation, Org
from attacksurf.infra.db.tenancy import get_scoped, scoped


@pytest.fixture
def two_orgs(db_session: Session) -> tuple[Org, Org]:
    acme, globex = Org(name="acme", slug="acme"), Org(name="globex", slug="globex")
    db_session.add_all([acme, globex])
    db_session.flush()
    return acme, globex


def test_github_installation_table_never_has_a_token_column() -> None:
    cols = {col.name for col in inspect(GitHubInstallation).columns}
    assert not any("token" in name or "secret" in name or "key" in name for name in cols)


def test_github_installations_are_tenant_isolated(
    db_session: Session, two_orgs: tuple[Org, Org]
) -> None:
    acme, globex = two_orgs
    row_a = GitHubInstallation(
        org_id=acme.id, installation_id=101, account="acme-org", account_type="Organization"
    )
    row_b = GitHubInstallation(
        org_id=globex.id, installation_id=202, account="globex-org", account_type="Organization"
    )
    db_session.add_all([row_a, row_b])
    db_session.flush()

    assert [r.account for r in db_session.scalars(scoped(GitHubInstallation, acme.id))] == [
        "acme-org"
    ]
    assert get_scoped(db_session, GitHubInstallation, row_a.id, globex.id) is None
    assert get_scoped(db_session, GitHubInstallation, row_a.id, acme.id) is row_a


def test_installation_id_is_globally_unique_across_orgs(
    db_session: Session, two_orgs: tuple[Org, Org]
) -> None:
    acme, globex = two_orgs
    db_session.add(
        GitHubInstallation(
            org_id=acme.id, installation_id=999, account="acme-org", account_type="Organization"
        )
    )
    db_session.flush()

    db_session.add(
        GitHubInstallation(
            org_id=globex.id, installation_id=999, account="acme-org", account_type="Organization"
        )
    )
    with pytest.raises(IntegrityError):
        db_session.flush()


def test_installation_id_must_be_positive(db_session: Session, two_orgs: tuple[Org, Org]) -> None:
    acme, _ = two_orgs
    db_session.add(
        GitHubInstallation(
            org_id=acme.id, installation_id=0, account="acme-org", account_type="Organization"
        )
    )
    with pytest.raises(IntegrityError):
        db_session.flush()


def test_uninstalled_at_must_match_uninstalled_status(
    db_session: Session, two_orgs: tuple[Org, Org]
) -> None:
    acme, _ = two_orgs
    db_session.add(
        GitHubInstallation(
            org_id=acme.id,
            installation_id=501,
            account="acme-org",
            account_type="Organization",
            status=InstallationStatus.UNINSTALLED,
            uninstalled_at=None,
        )
    )
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    db_session.add(
        GitHubInstallation(
            org_id=acme.id,
            installation_id=502,
            account="acme-org",
            account_type="Organization",
            status=InstallationStatus.ACTIVE,
            uninstalled_at=datetime.now(UTC),
        )
    )
    with pytest.raises(IntegrityError):
        db_session.flush()


def test_deleting_org_cascades_github_installations(
    db_session: Session, two_orgs: tuple[Org, Org]
) -> None:
    acme, globex = two_orgs
    db_session.add_all(
        [
            GitHubInstallation(
                org_id=acme.id, installation_id=301, account="acme-org", account_type="Organization"
            ),
            GitHubInstallation(
                org_id=globex.id,
                installation_id=302,
                account="globex-org",
                account_type="Organization",
            ),
        ]
    )
    db_session.flush()

    db_session.delete(acme)
    db_session.flush()
    db_session.expunge_all()

    remaining = db_session.scalars(select(GitHubInstallation)).all()
    assert [r.installation_id for r in remaining] == [302]

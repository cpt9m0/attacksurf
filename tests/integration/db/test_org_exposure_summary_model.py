"""Database-level guarantees of `org_exposure_summaries` (#111)."""

import pytest
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from attacksurf.infra.db.models import Org, OrgExposureSummary
from attacksurf.infra.db.tenancy import get_scoped, scoped


def _org(session: Session, name: str) -> Org:
    org = Org(name=name, slug=name)
    session.add(org)
    session.flush()
    return org


def test_one_org_exposure_summary_per_org(db_session: Session) -> None:
    acme = _org(db_session, "acme-summary")
    db_session.add(OrgExposureSummary(org_id=acme.id, graph_digest="a" * 64, summary={}))
    db_session.flush()
    db_session.add(OrgExposureSummary(org_id=acme.id, graph_digest="b" * 64, summary={}))

    with pytest.raises(IntegrityError):
        db_session.flush()


def test_org_exposure_summary_is_tenant_scoped_and_cascades(db_session: Session) -> None:
    acme = _org(db_session, "acme-iso")
    globex = _org(db_session, "globex-iso")
    mine = OrgExposureSummary(org_id=acme.id, graph_digest="1" * 64, summary={"headline": "a"})
    theirs = OrgExposureSummary(org_id=globex.id, graph_digest="2" * 64, summary={"headline": "g"})
    db_session.add_all([mine, theirs])
    db_session.flush()

    assert db_session.scalars(scoped(OrgExposureSummary, acme.id)).all() == [mine]
    assert get_scoped(db_session, OrgExposureSummary, theirs.id, acme.id) is None

    db_session.execute(delete(Org).where(Org.id == acme.id))
    assert db_session.scalars(select(OrgExposureSummary)).all() == [theirs]

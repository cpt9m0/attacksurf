"""Asset list and detail queries."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from attacksurf.domain.assets import AssetNotFound, AssetSource, AssetType, RelationKind
from attacksurf.domain.findings import (
    Confidence,
    FindingStatus,
    Severity,
    finding_fingerprint,
)
from attacksurf.domain.ids import uuid7
from attacksurf.domain.scans import ScanStatus, ScanTrigger
from attacksurf.infra.db.models import Asset, Finding, Org, Scan
from attacksurf.services import asset_views
from attacksurf.services.asset_views import AssetFilter, AssetStatus
from attacksurf.services.assets import (
    add_root_domain,
    archive_root_domain,
    record_asset,
    record_relation,
)

T0 = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)


@dataclass
class Tree:
    org: Org
    root: Asset
    www: Asset
    ip: Asset


def _org(session: Session, slug: str) -> Org:
    org = Org(name=slug, slug=slug)
    session.add(org)
    session.flush()
    return org


def _discovered(session: Session, org: Org, root: Asset, kind: AssetType, value: str) -> Asset:
    return record_asset(
        session, org.id, kind, value, source=AssetSource.DISCOVERED, parent_id=root.id, seen_at=T0
    )


def _tree(session: Session, slug: str = "acme", domain: str = "example.com") -> Tree:
    org = _org(session, slug)
    root = record_asset(session, org.id, AssetType.DOMAIN, domain, source=AssetSource.USER)
    www = _discovered(session, org, root, AssetType.SUBDOMAIN, f"www.{domain}")
    ip = _discovered(session, org, root, AssetType.IP, "192.0.2.10")
    return Tree(org, root, www, ip)


def _finding(
    session: Session,
    asset: Asset,
    severity: Severity,
    status: FindingStatus = FindingStatus.OPEN,
    rule_id: str = "dns.email.dmarc_missing",
) -> Finding:
    finding = Finding(
        org_id=asset.org_id,
        asset_id=asset.id,
        rule_id=rule_id,
        fingerprint=finding_fingerprint(asset.org_id, asset.id, rule_id),
        title="No DMARC record",
        description="The domain publishes no DMARC policy.",
        severity=severity,
        confidence=Confidence.HIGH,
        status=status,
        fixed_at=T0 if status is FindingStatus.FIXED else None,
        first_seen=T0,
        last_seen=T0,
    )
    session.add(finding)
    session.flush()
    return finding


def _values(page: asset_views.AssetPage) -> list[str]:
    return [row.value for row in page.items]


@pytest.fixture
def acme(db_session: Session) -> Tree:
    return _tree(db_session)


def test_list_groups_each_root_with_its_discovered_assets(db_session: Session, acme: Tree) -> None:
    other = record_asset(
        db_session, acme.org.id, AssetType.DOMAIN, "aaa.example", source=AssetSource.USER
    )

    page = asset_views.list_assets(db_session, acme.org.id, AssetFilter())

    assert _values(page) == [
        "aaa.example",
        "example.com",
        "192.0.2.10",
        "www.example.com",
    ]
    assert page.items[0].id == other.id
    assert (page.page, page.pages, page.total) == (1, 1, 4)
    www = page.items[3]
    assert (www.root_id, www.root_value, www.source) == (acme.root.id, "example.com", "discovered")


def test_list_never_includes_another_orgs_assets(db_session: Session, acme: Tree) -> None:
    globex = _tree(db_session, "globex", "globex.com")

    page = asset_views.list_assets(db_session, acme.org.id, AssetFilter())

    assert "globex.com" not in _values(page)
    assert all(row.id not in {globex.root.id, globex.www.id} for row in page.items)


@pytest.mark.parametrize(
    ("flt", "expected"),
    [
        (AssetFilter(type=AssetType.IP), ["192.0.2.10"]),
        (AssetFilter(q="WWW"), ["www.example.com"]),
        (AssetFilter(q="example"), ["example.com", "www.example.com"]),
    ],
)
def test_list_filters_by_type_and_search(
    db_session: Session, acme: Tree, flt: AssetFilter, expected: list[str]
) -> None:
    assert _values(asset_views.list_assets(db_session, acme.org.id, flt)) == expected


def test_search_treats_like_wildcards_literally(db_session: Session, acme: Tree) -> None:
    _discovered(db_session, acme.org, acme.root, AssetType.URL, "https://example.com/a_b%25c")

    def search(q: str) -> list[str]:
        return _values(asset_views.list_assets(db_session, acme.org.id, AssetFilter(q=q)))

    assert search("%") == ["https://example.com/a_b%25c"]
    assert search("_b%") == ["https://example.com/a_b%25c"]
    assert search("w_w") == []
    assert search("\\") == []


def test_list_filters_by_root(db_session: Session, acme: Tree) -> None:
    other = record_asset(
        db_session, acme.org.id, AssetType.DOMAIN, "example.org", source=AssetSource.USER
    )
    _discovered(db_session, acme.org, other, AssetType.SUBDOMAIN, "www.example.org")

    page = asset_views.list_assets(db_session, acme.org.id, AssetFilter(root_id=other.id))

    assert _values(page) == ["example.org", "www.example.org"]


def test_list_filters_by_tag(db_session: Session, acme: Tree) -> None:
    acme.www.tags = ["prod", "web"]
    acme.root.tags = ["prod", "core"]
    globex = _tree(db_session, "globex-tags", "globex.example")
    globex.root.tags = ["secret-tag"]
    db_session.flush()

    page = asset_views.list_assets(db_session, acme.org.id, AssetFilter(tag="PROD"))

    assert _values(page) == ["example.com", "www.example.com"]
    assert page.items[1].tags == ("prod", "web")
    assert asset_views.list_tags(db_session, acme.org.id) == ("core", "prod", "web")
    assert asset_views.list_tags(db_session, globex.org.id) == ("secret-tag",)


def test_list_shows_active_assets_unless_asked_for_archived(
    db_session: Session, acme: Tree
) -> None:
    other = record_asset(
        db_session, acme.org.id, AssetType.DOMAIN, "example.org", source=AssetSource.USER
    )
    archive_root_domain(db_session, acme.org.id, acme.root.id, actor_id=None)

    def listed(status: AssetStatus) -> list[str]:
        flt = AssetFilter(status=status)
        return _values(asset_views.list_assets(db_session, acme.org.id, flt))

    assert listed(AssetStatus.ACTIVE) == [other.value]
    assert listed(AssetStatus.ARCHIVED) == ["example.com", "192.0.2.10", "www.example.com"]
    assert len(listed(AssetStatus.ALL)) == 4


def test_list_paginates_and_clamps_the_page(
    db_session: Session, acme: Tree, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(asset_views, "PAGE_SIZE", 2)

    first = asset_views.list_assets(db_session, acme.org.id, AssetFilter(), page=1)
    last = asset_views.list_assets(db_session, acme.org.id, AssetFilter(), page=99)
    low = asset_views.list_assets(db_session, acme.org.id, AssetFilter(), page=0)

    assert (_values(first), first.pages, first.total) == (["example.com", "192.0.2.10"], 2, 3)
    assert (_values(last), last.page) == (["www.example.com"], 2)
    assert low.page == 1


def test_empty_list_has_one_page(db_session: Session) -> None:
    org = _org(db_session, "empty")

    page = asset_views.list_assets(db_session, org.id, AssetFilter())

    assert (page.items, page.page, page.pages, page.total) == ((), 1, 1, 0)


def test_open_finding_stats_ignore_closed_findings(db_session: Session, acme: Tree) -> None:
    _finding(db_session, acme.root, Severity.MEDIUM)
    _finding(db_session, acme.root, Severity.LOW, rule_id="dns.caa.missing")
    _finding(db_session, acme.root, Severity.CRITICAL, FindingStatus.FIXED, "dns.spf.missing")
    _finding(db_session, acme.www, Severity.HIGH, FindingStatus.ACCEPTED_RISK)

    rows = {
        r.value: r for r in asset_views.list_assets(db_session, acme.org.id, AssetFilter()).items
    }

    assert (rows["example.com"].open_findings, rows["example.com"].max_severity) == (2, "medium")
    assert (rows["www.example.com"].open_findings, rows["www.example.com"].max_severity) == (
        0,
        None,
    )


def test_regressed_findings_count_as_active(db_session: Session, acme: Tree) -> None:
    _finding(db_session, acme.root, Severity.HIGH, FindingStatus.REGRESSED)
    _finding(db_session, acme.root, Severity.LOW, rule_id="dns.caa.missing")

    rows = {
        r.value: r for r in asset_views.list_assets(db_session, acme.org.id, AssetFilter()).items
    }
    findings = asset_views.list_asset_findings(db_session, acme.org.id, acme.root.id)

    assert (rows["example.com"].open_findings, rows["example.com"].max_severity) == (2, "high")
    assert [finding.status for finding in findings] == [
        FindingStatus.REGRESSED,
        FindingStatus.OPEN,
    ]


def test_detail_has_relations_in_both_directions(db_session: Session, acme: Tree) -> None:
    cdn = _discovered(db_session, acme.org, acme.root, AssetType.SUBDOMAIN, "cdn.example.com")
    record_relation(db_session, acme.org.id, acme.www.id, cdn.id, RelationKind.CNAME_TO, seen_at=T0)
    record_relation(db_session, acme.org.id, cdn.id, acme.ip.id, RelationKind.RESOLVES_TO)

    detail = asset_views.get_asset_detail(db_session, acme.org.id, cdn.id)

    assert detail.asset.value == "cdn.example.com"
    assert [(r.kind, r.peer_value, r.peer_type) for r in detail.outgoing] == [
        ("resolves_to", "192.0.2.10", "ip")
    ]
    assert [(r.kind, r.peer_id, r.first_seen) for r in detail.incoming] == [
        ("cname_to", acme.www.id, T0)
    ]
    assert detail.discovered == 0


def test_root_detail_counts_discovered_assets(db_session: Session, acme: Tree) -> None:
    detail = asset_views.get_asset_detail(db_session, acme.org.id, acme.root.id)

    assert (detail.asset.root_id, detail.discovered) == (None, 2)


def test_detail_of_another_orgs_asset_is_not_found(db_session: Session, acme: Tree) -> None:
    globex = _tree(db_session, "globex", "globex.com")

    for lookup in (
        asset_views.get_asset_detail,
        asset_views.list_asset_findings,
        asset_views.list_asset_scans,
    ):
        with pytest.raises(AssetNotFound):
            lookup(db_session, acme.org.id, globex.root.id)
    with pytest.raises(AssetNotFound):
        asset_views.get_asset(db_session, acme.org.id, uuid7())


def test_asset_findings_list_open_worst_first(db_session: Session, acme: Tree) -> None:
    _finding(db_session, acme.root, Severity.CRITICAL, FindingStatus.FIXED, "dns.spf.missing")
    _finding(db_session, acme.root, Severity.LOW, rule_id="dns.caa.missing")
    _finding(db_session, acme.root, Severity.HIGH)
    _finding(db_session, acme.www, Severity.MEDIUM)

    findings = asset_views.list_asset_findings(db_session, acme.org.id, acme.root.id)

    assert [(f.rule_id, f.status) for f in findings] == [
        ("dns.email.dmarc_missing", "open"),
        ("dns.caa.missing", "open"),
        ("dns.spf.missing", "fixed"),
    ]


def test_asset_scans_come_from_its_root_newest_first(db_session: Session, acme: Tree) -> None:
    def scan(created: datetime) -> Scan:
        row = Scan(
            org_id=acme.org.id,
            root_asset_id=acme.root.id,
            profile="dns_passive",
            status=ScanStatus.COMPLETED,
            triggered_by=ScanTrigger.USER,
            created_at=created,
        )
        db_session.add(row)
        db_session.flush()
        return row

    old, new = scan(T0), scan(T0 + timedelta(days=1))

    from_child = asset_views.list_asset_scans(db_session, acme.org.id, acme.www.id)
    from_root = asset_views.list_asset_scans(db_session, acme.org.id, acme.root.id)

    assert [s.id for s in from_child] == [new.id, old.id]
    assert from_root == from_child
    assert from_root[0].profile == "dns_passive"


def test_root_options_list_root_domains_only(db_session: Session, acme: Tree) -> None:
    archive_root_domain(db_session, acme.org.id, acme.root.id, actor_id=None)
    other = record_asset(
        db_session, acme.org.id, AssetType.DOMAIN, "example.org", source=AssetSource.USER
    )

    options = asset_views.list_root_domains(db_session, acme.org.id)

    assert [(o.id, o.value, o.is_active) for o in options] == [
        (acme.root.id, "example.com", False),
        (other.id, "example.org", True),
    ]


def test_list_assets_filters_by_technology_and_detail_exposes_web_panels(
    db_session: Session, acme: Tree
) -> None:
    wp_url = record_asset(
        db_session,
        acme.org.id,
        AssetType.URL,
        "https://www.example.com/",
        source=AssetSource.DISCOVERED,
        parent_id=acme.root.id,
        seen_at=T0,
    )
    wp_url.details = {
        "web": {
            "status_code": 200,
            "title": "Acme Portal",
            "final_url": "https://www.example.com/",
            "content_type": "text/html; charset=utf-8",
            "redirect_chain": [{"url": "http://www.example.com/", "status": 301}],
            "redirect_stopped_out_of_scope": False,
        },
        "technologies": [
            {"name": "WordPress", "version": "6.5.2", "categories": ["CMS"], "confidence": 100},
            {
                "name": "Nginx",
                "version": "1.26.2",
                "categories": ["Web servers"],
                "confidence": 100,
            },
        ],
        "tls": {
            "protocol": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "issuer": "CN=R10,O=Let's Encrypt",
            "subject": "CN=www.example.com",
            "not_before": "2026-10-01T00:00:00+00:00",
            "not_after": "2027-01-01T00:00:00+00:00",
            "trusted_chain": True,
            "hostname_matches": True,
            "error_code": None,
            "key_type": "EC",
            "key_size": 256,
            "legacy_protocols_accepted": [],
        },
        "security_headers": {
            "hsts": True,
            "csp": False,
            "clickjacking_protected": True,
            "nosniff": True,
            "redirects_to_https": True,
        },
    }
    other_org = Org(name="globex", slug="globex")
    db_session.add(other_org)
    db_session.flush()
    other_url = record_asset(
        db_session,
        other_org.id,
        AssetType.URL,
        "https://globex.example/",
        source=AssetSource.USER,
        seen_at=T0,
    )
    other_url.details = {
        "technologies": [{"name": "Django", "version": "5.0", "categories": [], "confidence": 100}]
    }
    db_session.flush()

    assert asset_views.list_technologies(db_session, acme.org.id) == ("Nginx", "WordPress")
    assert asset_views.list_technologies(db_session, other_org.id) == ("Django",)

    filtered = asset_views.list_assets(db_session, acme.org.id, AssetFilter(tech="wordpress"))
    assert [item.value for item in filtered.items] == ["https://www.example.com/"]
    assert asset_views.list_assets(db_session, acme.org.id, AssetFilter(tech="Django")).total == 0

    detail = asset_views.get_asset_detail(db_session, acme.org.id, wp_url.id)
    assert detail.web is not None
    assert detail.web.status_code == 200
    assert detail.web.title == "Acme Portal"
    assert [h.url for h in detail.web.redirect_chain] == ["http://www.example.com/"]
    assert [(t.name, t.version) for t in detail.technologies] == [
        ("WordPress", "6.5.2"),
        ("Nginx", "1.26.2"),
    ]
    assert detail.tls is not None
    assert detail.tls.protocol == "TLSv1.3"
    assert detail.tls.issuer == "CN=R10,O=Let's Encrypt"
    assert [(h.key, h.passed) for h in detail.security_headers] == [
        ("hsts", True),
        ("csp", False),
        ("clickjacking_protected", True),
        ("nosniff", True),
        ("redirects_to_https", True),
    ]


def test_asset_views_expose_enclosing_and_nested_roots_and_isolate_tenants(
    db_session: Session,
) -> None:
    org_a = Org(name="alpha", slug="alpha")
    org_b = Org(name="beta", slug="beta")
    db_session.add_all([org_a, org_b])
    db_session.flush()
    top = add_root_domain(db_session, org_a.id, "example.com", actor_id=None)
    mid = add_root_domain(db_session, org_a.id, "eng.example.com", actor_id=None)
    leaf = add_root_domain(db_session, org_a.id, "dev.eng.example.com", actor_id=None)
    add_root_domain(db_session, org_b.id, "ops.example.com", actor_id=None)

    listed = {
        item.value: item
        for item in asset_views.list_assets(db_session, org_a.id, AssetFilter()).items
    }
    assert (
        listed["example.com"].enclosing_root_id,
        listed["example.com"].enclosing_root_value,
    ) == (
        None,
        None,
    )
    assert (
        listed["eng.example.com"].enclosing_root_id,
        listed["eng.example.com"].enclosing_root_value,
    ) == (
        top.id,
        "example.com",
    )
    assert (
        listed["dev.eng.example.com"].enclosing_root_id,
        listed["dev.eng.example.com"].enclosing_root_value,
    ) == (mid.id, "eng.example.com")

    top_detail = asset_views.get_asset_detail(db_session, org_a.id, top.id)
    mid_detail = asset_views.get_asset_detail(db_session, org_a.id, mid.id)
    assert [(r.id, r.value) for r in top_detail.nested_roots] == [(mid.id, "eng.example.com")]
    assert [(r.id, r.value) for r in mid_detail.nested_roots] == [(leaf.id, "dev.eng.example.com")]

    archive_root_domain(db_session, org_a.id, mid.id, actor_id=None)
    assert asset_views.get_asset(db_session, org_a.id, mid.id).enclosing_root_id is None
    assert asset_views.get_asset(db_session, org_a.id, leaf.id).enclosing_root_id == top.id
    assert [
        r.value for r in asset_views.get_asset_detail(db_session, org_a.id, top.id).nested_roots
    ] == ["dev.eng.example.com"]

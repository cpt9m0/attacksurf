"""`/api/v1/assets` against real Postgres, signed in through the real signup flow."""

import re
from typing import Any

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from attacksurf.domain.accounts import Role
from attacksurf.domain.assets import AssetSource, AssetType
from attacksurf.domain.ids import uuid7
from attacksurf.infra.db.models import Asset, Membership, ScanSchedule, User
from attacksurf.services.assets import record_asset
from tests.helpers import make_settings

_CSRF = re.compile(r'name="csrf_token" value="([^"]+)"')


def _csrf(client: FlaskClient, path: str) -> str:
    match = _CSRF.search(client.get(path).get_data(as_text=True))
    assert match
    return match.group(1)


def _signup(app: Flask, email: str) -> FlaskClient:
    client = app.test_client()
    response = client.post(
        "/signup",
        data={
            "email": email,
            "password": "correct horse battery",
            "org_name": email.split("@", maxsplit=1)[0],
            "csrf_token": _csrf(client, "/signup"),
        },
    )
    assert response.status_code == 302, response.get_data(as_text=True)
    return client


def _post(client: FlaskClient, path: str, body: Any = None) -> Any:
    return client.post(path, json=body, headers={"X-CSRFToken": _csrf(client, "/dashboard")})


def _put(client: FlaskClient, path: str, body: Any = None) -> Any:
    return client.put(path, json=body, headers={"X-CSRFToken": _csrf(client, "/dashboard")})


def _add(client: FlaskClient, value: str) -> dict[str, Any]:
    response = _post(client, "/api/v1/assets", {"value": value})
    assert response.status_code == 201, response.get_json()
    return response.get_json()


@pytest.fixture
def alice(db_app: Flask) -> FlaskClient:
    return _signup(db_app, "alice@example.com")


@pytest.fixture
def bob(db_app: Flask) -> FlaskClient:
    return _signup(db_app, "bob@example.com")


def _set_role(session: Session, email: str, role: Role) -> None:
    user = session.scalars(select(User).where(User.email == email)).one()
    membership = session.scalars(select(Membership).where(Membership.user_id == user.id)).one()
    membership.role = role
    session.commit()


def test_anonymous_requests_get_401(db_app: Flask) -> None:
    client = db_app.test_client()

    assert client.get("/api/v1/assets").status_code == 401
    assert client.get(f"/api/v1/assets/{uuid7()}").status_code == 401
    assert client.post("/api/v1/assets", json={"value": "example.com"}).status_code == 401


def test_add_list_and_get_a_root_domain(alice: FlaskClient) -> None:
    created = _add(alice, "Example.COM")

    listed = alice.get("/api/v1/assets").get_json()
    detail = alice.get(f"/api/v1/assets/{created['id']}").get_json()

    assert (created["value"], created["type"], created["source"]) == (
        "example.com",
        "domain",
        "user",
    )
    assert created["open_findings"] == 0
    assert listed["total"] == 1
    assert [item["id"] for item in listed["items"]] == [created["id"]]
    assert (listed["page"], listed["pages"]) == (1, 1)
    assert detail["asset"] == created
    assert (detail["outgoing"], detail["incoming"], detail["discovered"]) == ([], [], 0)


def test_add_returns_location_and_iso_timestamps(alice: FlaskClient) -> None:
    response = _post(alice, "/api/v1/assets", {"value": "example.com"})

    body = response.get_json()
    assert response.headers["Location"] == f"/api/v1/assets/{body['id']}"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT[\d:.]+\+00:00", body["first_seen"])


@pytest.mark.parametrize("body", [None, {}, {"value": 7}, ["example.com"]])
def test_add_rejects_malformed_bodies(alice: FlaskClient, body: Any) -> None:
    response = _post(alice, "/api/v1/assets", body)

    assert response.status_code == 422
    assert response.get_json()["error"] == "Unprocessable Entity"


def test_add_rejects_unscannable_names_with_a_message(alice: FlaskClient) -> None:
    response = _post(alice, "/api/v1/assets", {"value": "printer.corp"})

    assert response.status_code == 422
    assert response.get_json() == {
        "error": "Unprocessable Entity",
        "message": "Internal-only domain names can't be scanned.",
    }


def test_add_twice_is_a_conflict(alice: FlaskClient) -> None:
    _add(alice, "example.com")

    response = _post(alice, "/api/v1/assets", {"value": "example.com"})

    assert response.status_code == 409
    assert response.get_json()["message"] == "example.com is already in your assets."


def test_api_registration_applies_configured_schedule_default(
    db_app: Flask, alice: FlaskClient, db_session: Session
) -> None:
    # `web.auth` stores the settings under this key; routes read them through `get_settings()`.
    db_app.extensions["auth_settings"] = make_settings(scan_default_frequency="off")

    created = _add(alice, "example.com")

    asset = db_session.scalars(select(Asset).where(Asset.value == "example.com")).one()
    assert str(asset.id) == created["id"]
    schedule = db_session.scalars(
        select(ScanSchedule).where(ScanSchedule.root_asset_id == asset.id)
    ).one()
    assert not schedule.enabled
    assert schedule.next_run_at is None


def test_add_without_csrf_token_is_rejected(alice: FlaskClient) -> None:
    assert alice.post("/api/v1/assets", json={"value": "example.com"}).status_code == 400


def test_list_applies_filters(alice: FlaskClient, db_session: Session) -> None:
    root = _add(alice, "example.com")
    asset = db_session.get(Asset, root["id"])
    assert asset is not None
    record_asset(
        db_session,
        asset.org_id,
        AssetType.SUBDOMAIN,
        "www.example.com",
        source=AssetSource.DISCOVERED,
        parent_id=asset.id,
    )
    db_session.commit()

    by_type = alice.get("/api/v1/assets?type=subdomain&status=all").get_json()
    by_root = alice.get(f"/api/v1/assets?root={root['id']}&q=www&tag=&page=1").get_json()

    assert [i["value"] for i in by_type["items"]] == ["www.example.com"]
    assert [i["value"] for i in by_root["items"]] == ["www.example.com"]
    assert by_root["items"][0]["root_value"] == "example.com"


@pytest.mark.parametrize(
    "query",
    ["type=server", "root=not-a-uuid", "status=deleted", f"tag={'t' * 51}", f"q={'q' * 254}"],
)
def test_list_rejects_bad_filters(alice: FlaskClient, query: str) -> None:
    response = alice.get(f"/api/v1/assets?{query}")

    assert response.status_code == 400
    assert response.get_json() == {"error": "Bad Request"}


def test_findings_and_scans_of_a_new_root_are_empty(alice: FlaskClient) -> None:
    root = _add(alice, "example.com")

    findings = alice.get(f"/api/v1/assets/{root['id']}/findings")
    scans = alice.get(f"/api/v1/assets/{root['id']}/scans")

    assert (findings.status_code, findings.get_json()) == (200, {"items": []})
    assert (scans.status_code, scans.get_json()) == (200, {"items": []})


def test_owner_can_archive_a_root(alice: FlaskClient) -> None:
    root = _add(alice, "example.com")

    response = _post(alice, f"/api/v1/assets/{root['id']}/archive")

    assert response.status_code == 200
    assert response.get_json()["is_active"] is False
    assert alice.get("/api/v1/assets").get_json()["total"] == 0
    assert alice.get("/api/v1/assets?status=archived").get_json()["total"] == 1


def test_members_cannot_archive(alice: FlaskClient, db_session: Session) -> None:
    root = _add(alice, "example.com")
    _set_role(db_session, "alice@example.com", Role.MEMBER)

    response = _post(alice, f"/api/v1/assets/{root['id']}/archive")

    assert response.status_code == 403
    assert alice.get(f"/api/v1/assets/{root['id']}").get_json()["asset"]["is_active"] is True


def test_admins_can_archive(alice: FlaskClient, db_session: Session) -> None:
    root = _add(alice, "example.com")
    _set_role(db_session, "alice@example.com", Role.ADMIN)

    assert _post(alice, f"/api/v1/assets/{root['id']}/archive").status_code == 200


def test_archiving_a_discovered_asset_is_not_found(alice: FlaskClient, db_session: Session) -> None:
    root = _add(alice, "example.com")
    asset = db_session.get(Asset, root["id"])
    assert asset is not None
    www = record_asset(
        db_session,
        asset.org_id,
        AssetType.SUBDOMAIN,
        "www.example.com",
        source=AssetSource.DISCOVERED,
        parent_id=asset.id,
    )
    db_session.commit()

    assert _post(alice, f"/api/v1/assets/{www.id}/archive").status_code == 404


def test_another_org_cannot_see_or_archive_the_asset(alice: FlaskClient, bob: FlaskClient) -> None:
    root = _add(alice, "example.com")
    asset_url = f"/api/v1/assets/{root['id']}"

    assert bob.get("/api/v1/assets?status=all").get_json()["total"] == 0
    assert bob.get(f"/api/v1/assets?root={root['id']}").get_json()["total"] == 0
    for path in (asset_url, f"{asset_url}/findings", f"{asset_url}/scans"):
        response = bob.get(path)
        assert response.status_code == 404
        assert response.get_json() == {"error": "Not Found", "message": "Asset not found."}
    assert _post(bob, f"{asset_url}/archive").status_code == 404
    assert alice.get(asset_url).get_json()["asset"]["is_active"] is True


def test_another_org_can_add_the_same_domain(alice: FlaskClient, bob: FlaskClient) -> None:
    mine = _add(alice, "example.com")
    theirs = _add(bob, "example.com")

    assert mine["id"] != theirs["id"]


def test_asset_detail_exposes_dns_and_ip_metadata(alice: FlaskClient, db_session: Session) -> None:
    root = _add(alice, "example.com")
    root_asset = db_session.get(Asset, root["id"])
    assert root_asset is not None
    root_asset.details = {
        "dns": {
            "a": ["203.0.113.10"],
            "cname_chain": ["example.com", "cdn.example.net"],
        }
    }
    ip = record_asset(
        db_session,
        root_asset.org_id,
        AssetType.IP,
        "203.0.113.10",
        source=AssetSource.DISCOVERED,
        parent_id=root_asset.id,
    )
    ip.details = {"ip": {"ptr": "host.example.net", "asn": 13335, "org": "CLOUDFLARENET"}}
    ip_id = ip.id
    db_session.commit()

    root_detail = alice.get(f"/api/v1/assets/{root['id']}").get_json()
    ip_detail = alice.get(f"/api/v1/assets/{ip_id}").get_json()

    assert root_detail["dns"]["chain"] == [
        "example.com",
        "cdn.example.net",
        "203.0.113.10",
    ]
    assert root_detail["dns"]["records"][0] == {"type": "A", "values": ["203.0.113.10"]}
    assert ip_detail["ip"] == {
        "ptr": "host.example.net",
        "asn": 13335,
        "org": "CLOUDFLARENET",
        "country": None,
    }


def test_api_add_url_filter_by_tech_and_tenant_isolation(
    alice: FlaskClient, bob: FlaskClient, db_session: Session
) -> None:
    bad_type = _post(alice, "/api/v1/assets", {"value": "https://app.example.com/", "type": "ip"})
    assert bad_type.status_code == 422

    created = _post(
        alice,
        "/api/v1/assets",
        {"value": "https://app.example.com/portal", "type": "url"},
    )
    assert created.status_code == 201
    url_json = created.get_json()
    assert url_json["type"] == "url"
    assert url_json["verification"] == "none"
    assert created.headers["Location"] == f"/api/v1/assets/{url_json['id']}"

    dup = _post(
        alice,
        "/api/v1/assets",
        {"value": "https://app.example.com/portal", "type": "url"},
    )
    assert dup.status_code == 409

    asset = db_session.get(Asset, url_json["id"])
    assert asset is not None
    asset.details = {
        "web": {
            "status_code": 200,
            "title": "Portal",
            "final_url": "https://app.example.com/portal",
        },
        "technologies": [
            {"name": "Nginx", "version": "1.26.2", "categories": ["Web servers"], "confidence": 100}
        ],
        "tls": {"protocol": "TLSv1.3", "issuer": "CN=R10", "trusted_chain": True},
        "security_headers": {"hsts": True, "csp": False},
    }
    db_session.commit()

    filtered = alice.get("/api/v1/assets?tech=Nginx").get_json()
    assert filtered["total"] == 1
    assert [item["id"] for item in filtered["items"]] == [url_json["id"]]

    detail = alice.get(f"/api/v1/assets/{url_json['id']}").get_json()
    assert detail["web"]["status_code"] == 200
    assert detail["technologies"][0]["name"] == "Nginx"
    assert detail["tls"]["protocol"] == "TLSv1.3"
    assert any(row["key"] == "hsts" and row["passed"] is True for row in detail["security_headers"])

    # Tenant isolation: Bob cannot read Alice's URL or filter her tech.
    assert bob.get(f"/api/v1/assets/{url_json['id']}").status_code == 404
    assert bob.get("/api/v1/assets?tech=Nginx").get_json()["total"] == 0

    # Non-string "type" values return 422 rather than raising TypeError in set lookup.
    assert _post(alice, "/api/v1/assets", {"value": "example.com", "type": []}).status_code == 422
    assert _post(alice, "/api/v1/assets", {"value": "example.com", "type": {}}).status_code == 422


def test_put_asset_tags_normalizes_filters_preserves_notable_and_isolates_orgs(
    alice: FlaskClient, bob: FlaskClient, db_session: Session
) -> None:
    root = _add(alice, "example.com")
    tags_url = f"/api/v1/assets/{root['id']}/tags"

    # Anonymous and CSRF-less requests rejected.
    assert db_session.get(Asset, root["id"]) is not None
    assert alice.put(tags_url, json={"tags": ["prod"]}).status_code == 400

    # Member role is allowed to edit tags.
    _set_role(db_session, "alice@example.com", Role.MEMBER)
    updated = _put(alice, tags_url, {"tags": [" Prod ", "team-payments", "prod"]})
    assert updated.status_code == 200
    assert updated.get_json()["tags"] == ["prod", "team-payments"]

    # Asset now matches case-insensitive tag filter.
    for query in ("prod", "PROD"):
        listed = alice.get(f"/api/v1/assets?tag={query}").get_json()
        assert [item["id"] for item in listed["items"]] == [root["id"]]

    # Pre-existing AI-managed `notable` tag is preserved and cannot be submitted manually.
    asset = db_session.get(Asset, root["id"])
    assert asset is not None
    asset.tags = ["prod", "notable"]
    db_session.commit()
    assert _put(alice, tags_url, {"tags": ["notable"]}).status_code == 422
    preserved = _put(alice, tags_url, {"tags": ["edge"]})
    assert preserved.status_code == 200
    assert preserved.get_json()["tags"] == ["edge", "notable"]
    cleared = _put(alice, tags_url, {"tags": []})
    assert cleared.status_code == 200
    assert cleared.get_json()["tags"] == ["notable"]

    # Tenant isolation: Bob gets 404 and Alice's asset stays untouched.
    foreign = _put(bob, tags_url, {"tags": ["hijack"]})
    assert foreign.status_code == 404
    assert foreign.get_json() == {"error": "Not Found", "message": "Asset not found."}
    assert alice.get(f"/api/v1/assets/{root['id']}").get_json()["asset"]["tags"] == ["notable"]


@pytest.mark.parametrize(
    "body",
    [
        None,
        {},
        {"tags": "prod"},
        {"tags": [123]},
        {"tags": [True]},
        {"tags": [""]},
        {"tags": ["bad tag"]},
        {"tags": ["a" * 51]},
        {"tags": [f"t{i}" for i in range(21)]},
        {"tags": ["notable"]},
    ],
)
def test_put_asset_tags_rejects_malformed_or_invalid_bodies(alice: FlaskClient, body: Any) -> None:
    root = _add(alice, "example.com")

    response = _put(alice, f"/api/v1/assets/{root['id']}/tags", body)

    assert response.status_code == 422
    assert response.get_json()["error"] == "Unprocessable Entity"


def test_put_asset_tags_requires_authentication(db_app: Flask) -> None:
    client = db_app.test_client()

    assert client.put(f"/api/v1/assets/{uuid7()}/tags", json={"tags": ["prod"]}).status_code == 401


def test_overlapping_roots_api_fields_and_tenant_isolation(
    alice: FlaskClient, bob: FlaskClient
) -> None:
    parent = _add(alice, "example.com")
    nested = _add(alice, "eng.example.com")
    _add(bob, "ops.example.com")

    nested_asset = alice.get(f"/api/v1/assets/{nested['id']}").get_json()["asset"]
    parent_detail = alice.get(f"/api/v1/assets/{parent['id']}").get_json()
    assert nested_asset["enclosing_root_id"] == parent["id"]
    assert nested_asset["enclosing_root_value"] == "example.com"
    assert parent_detail["asset"]["enclosing_root_id"] is None
    assert parent_detail["nested_roots"] == [
        {"id": nested["id"], "is_active": True, "value": "eng.example.com"}
    ]

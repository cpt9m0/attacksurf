"""Integration tests for `services.binary_views` against real Postgres (#108)."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy.orm import Session

from attacksurf.domain.artifacts import ArtifactKind
from attacksurf.domain.assets import AssetNotFound, AssetSource, AssetType, RelationKind
from attacksurf.domain.findings import EvidenceKind, FindingStatus, Severity
from attacksurf.domain.scans import ScanStatus, ScanTrigger
from attacksurf.infra.db.models import Artifact, Asset, Org, Scan
from attacksurf.services.assets import record_asset, record_relation
from attacksurf.services.binary_views import (
    BinaryFindingCategory,
    binary_exists,
    get_binary,
    list_binaries,
)
from tests.integration.factories import make_finding

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def _org(session: Session, slug: str) -> Org:
    org = Org(name=slug, slug=slug)
    session.add(org)
    session.commit()
    return org


def _binary(
    session: Session,
    org: Org,
    digest_char: str,
    *,
    details: dict[str, object],
    uploaded_at: datetime = T0,
    size_bytes: int = 2048,
) -> Asset:
    asset = record_asset(
        session, org.id, AssetType.BINARY, f"sha256:{digest_char * 64}", source=AssetSource.USER
    )
    asset.details = dict(details)
    session.flush()
    artifact = Artifact(
        org_id=org.id,
        asset_id=asset.id,
        kind=ArtifactKind.BINARY,
        sha256=digest_char * 64,
        size_bytes=size_bytes,
        storage_key=f"{org.id}/{uuid4()}",
        key_envelope=b"\x01" + b"e" * 60,
        delete_after=uploaded_at + timedelta(days=1),
    )
    artifact.created_at = uploaded_at
    session.add(artifact)
    session.commit()
    return asset


def test_list_and_detail_for_apk_with_sdks_endpoints_and_versions(db_session: Session) -> None:
    org = _org(db_session, "apk-org")
    other = _org(db_session, "other-org")
    v1 = _binary(
        db_session,
        org,
        "1",
        uploaded_at=T0 - timedelta(days=1),
        details={
            "upload": {"filename": "acme-1.0.apk", "format_hint": "zip"},
            "android": {
                "package": "com.acme.pay",
                "version_name": "1.0.0",
                "version_code": "10",
                "effective_target_sdk": 30,
                "signing": {"signed": True, "schemes": ["v2"], "certificates": []},
            },
        },
    )
    v2 = _binary(
        db_session,
        org,
        "2",
        uploaded_at=T0,
        details={
            "upload": {
                "filename": "acme-2.0.apk",
                "format_hint": "zip",
                "previous_asset_id": str(v1.id),
            },
            "hashes": {"sha256": "2" * 64, "sha1": "a" * 40, "md5": "b" * 32},
            "binary": {
                "format": "apk",
                "slices": [
                    {
                        "index": 0,
                        "format": "elf",
                        "abi": "arm64-v8a",
                        "path": "lib/arm64-v8a/libcrypto.so",
                        "arch": "arm64",
                        "bitness": 64,
                        "file_type": "shared_library",
                        "stripped": True,
                        "libraries": ["libc.so"],
                        "hardening": {
                            "nx": True,
                            "relro": "full",
                            "stack_canary": True,
                            "fortify": False,
                        },
                    }
                ],
            },
            "components": [
                {
                    "name": "OpenSSL",
                    "version": "1.1.1k",
                    "source": "embedded_string",
                    "evidence": "OpenSSL 1.1.1k",
                }
            ],
            "android": {
                "package": "com.acme.pay",
                "version_name": "2.0.0",
                "version_code": "20",
                "min_sdk": 24,
                "target_sdk": 34,
                "effective_target_sdk": 34,
                "debuggable": True,
                "permissions": ["android.permission.INTERNET", "android.permission.CAMERA"],
                "dangerous_permissions": ["android.permission.CAMERA"],
                "signing": {"signed": True, "schemes": ["v1", "v2"], "certificates": []},
            },
            "android_sdks": {
                "osv_snapshot": {"snapshot_id": "2026-12-01", "synced_at": T0.isoformat()},
                "build_metadata": {"agp_version": "8.4.0", "kotlin_version": "2.0.0"},
                "summary": {
                    "total_sdks": 1,
                    "versioned_sdks": 1,
                    "vulnerable_sdks": 1,
                    "tracker_count": 0,
                    "tracker_categories": [],
                },
                "sdks": [
                    {
                        "name": "OkHttp",
                        "package": "com.squareup.okhttp3:okhttp",
                        "versions": ["3.12.0"],
                        "category": "networking",
                        "is_tracker": False,
                        "sources": ["gradle_metadata"],
                        "vulnerable": True,
                    }
                ],
            },
            "static_references": {
                "info_only": ["https://external.example.net"],
                "truncated": False,
            },
            "secrets_scan": {
                "format": "apk",
                "sources_scanned": 5,
                "strings_bytes": 4096,
                "truncated": False,
            },
        },
    )
    linked_url = record_asset(
        db_session,
        org.id,
        AssetType.URL,
        "https://api.acme.example.com/",
        source=AssetSource.DISCOVERED,
    )
    record_relation(db_session, org.id, v2.id, linked_url.id, RelationKind.REFERENCES, seen_at=T0)
    db_session.add(
        Scan(
            org_id=org.id,
            root_asset_id=v2.id,
            profile="binary_static",
            status=ScanStatus.COMPLETED,
            triggered_by=ScanTrigger.USER,
            started_at=T0,
            finished_at=T0,
            stats={"revision": "2" * 64},
        )
    )
    make_finding(
        db_session,
        org.id,
        v2.id,
        rule_id="binary.components.known_vulnerable",
        severity=Severity.HIGH,
        title="Vulnerable OpenSSL",
        evidence=(
            (
                EvidenceKind.RAW,
                {"product": "OpenSSL", "total_cves": 2, "kev_count": 1, "max_cvss": 8.1},
            ),
        ),
    )
    make_finding(
        db_session,
        org.id,
        v2.id,
        rule_id="binary.android.vulnerable_library",
        severity=Severity.MEDIUM,
        title="Vulnerable OkHttp",
        evidence=(
            (
                EvidenceKind.RAW,
                {
                    "package": "com.squareup.okhttp3:okhttp",
                    "total_advisories": 1,
                    "fixed_versions": ["4.12.0"],
                },
            ),
        ),
    )
    make_finding(
        db_session,
        org.id,
        v2.id,
        rule_id="binary.android.debuggable",
        severity=Severity.HIGH,
        title="APK is debuggable",
    )
    db_session.commit()

    page = list_binaries(db_session, org.id)
    assert page.total == 2
    assert [item.id for item in page.items] == [v2.id, v1.id]
    assert page.items[0].open_findings == 3

    detail = get_binary(db_session, org.id, v2.id)
    assert detail.hashes.sha1 == "a" * 40
    assert detail.hardening.rows[0].abi == "arm64-v8a"
    assert detail.components.native_components[0].cve_count == 2
    assert detail.components.native_components[0].finding_id is not None
    assert detail.components.android_sdks[0].advisory_count == 1
    assert detail.components.android_sdks[0].fixed_versions == ("4.12.0",)
    assert [a.id for a in detail.endpoints.linked_assets] == [linked_url.id]
    assert detail.endpoints.external_references == ("https://external.example.net",)
    assert [v.id for v in detail.versions] == [v2.id, v1.id]
    assert [g.category for g in detail.groups] == [
        BinaryFindingCategory.COMPONENTS,
        BinaryFindingCategory.MOBILE,
    ]

    assert binary_exists(db_session, org.id, v2.id) is True
    assert binary_exists(db_session, other.id, v2.id) is False
    with pytest.raises(AssetNotFound):
        get_binary(db_session, other.id, v2.id)


def test_component_links_ignore_display_cap_closed_findings_and_version_mismatch(
    db_session: Session,
) -> None:
    org = _org(db_session, "cap-org")
    asset = _binary(
        db_session,
        org,
        "3",
        details={
            "binary": {"format": "apk", "slices": []},
            "components": [
                {
                    "name": "OpenSSL",
                    "version": "1.1.1k",
                    "source": "embedded_string",
                    "evidence": "OpenSSL 1.1.1k",
                },
                {
                    "name": "OpenSSL",
                    "version": "3.0.14",
                    "source": "soname",
                    "evidence": "libssl.so.3",
                },
                {
                    "name": "OpenSSL",
                    "version": None,
                    "source": "import",
                    "evidence": "SSL_connect",
                },
                {
                    "name": "zlib",
                    "version": "1.2.11",
                    "source": "embedded_string",
                    "evidence": "zlib 1.2.11",
                },
            ],
            "android_sdks": {
                "osv_snapshot": {"snapshot_id": "2026-12-01", "synced_at": T0.isoformat()},
                "build_metadata": {},
                "summary": {
                    "total_sdks": 2,
                    "versioned_sdks": 2,
                    "vulnerable_sdks": 2,
                    "tracker_count": 0,
                    "tracker_categories": [],
                },
                "sdks": [
                    {
                        "name": "OkHttp",
                        "package": "com.squareup.okhttp3:okhttp",
                        "versions": ["3.12.0"],
                        "category": "networking",
                        "is_tracker": False,
                        "sources": ["gradle_metadata"],
                        "vulnerable": True,
                    },
                    {
                        "name": "Retrofit",
                        "package": "com.squareup.retrofit2:retrofit",
                        "versions": ["2.5.0"],
                        "category": "networking",
                        "is_tracker": False,
                        "sources": ["gradle_metadata"],
                        "vulnerable": True,
                    },
                ],
            },
        },
    )
    # Fill past MAX_FINDINGS (200) with higher-severity findings so INFO/LOW component findings
    # fall outside the display window.
    for i in range(205):
        make_finding(
            db_session,
            org.id,
            asset.id,
            rule_id="binary.hardening.no_pie",
            severity=Severity.HIGH,
            location=f"lib/slice_{i}.so",
            title=f"Missing PIE {i}",
        )
    openssl_finding = make_finding(
        db_session,
        org.id,
        asset.id,
        rule_id="binary.components.known_vulnerable",
        severity=Severity.LOW,
        location="openssl",
        title="Vulnerable OpenSSL",
        evidence=(
            (
                EvidenceKind.RAW,
                {
                    "product": "OpenSSL",
                    "version": "1.1.1k",
                    "versions": ["1.1.1k"],
                    "total_cves": 3,
                    "max_cvss": 6.5,
                },
            ),
        ),
    )
    make_finding(
        db_session,
        org.id,
        asset.id,
        rule_id="binary.components.known_vulnerable",
        severity=Severity.HIGH,
        location="zlib",
        status=FindingStatus.FIXED,
        title="Fixed zlib CVE",
        evidence=(
            (
                EvidenceKind.RAW,
                {
                    "product": "zlib",
                    "version": "1.2.11",
                    "versions": ["1.2.11"],
                    "total_cves": 1,
                },
            ),
        ),
    )
    okhttp_finding = make_finding(
        db_session,
        org.id,
        asset.id,
        rule_id="binary.android.vulnerable_library",
        severity=Severity.INFO,
        location="pkg:maven/com.squareup.okhttp3/okhttp@3.12.0",
        title="Vulnerable OkHttp",
        evidence=(
            (
                EvidenceKind.RAW,
                {"package": "com.squareup.okhttp3:okhttp", "total_advisories": 2},
            ),
        ),
    )
    make_finding(
        db_session,
        org.id,
        asset.id,
        rule_id="binary.android.vulnerable_library",
        severity=Severity.HIGH,
        location="pkg:maven/com.squareup.retrofit2/retrofit@2.5.0",
        status=FindingStatus.FALSE_POSITIVE,
        title="Dismissed Retrofit advisory",
        evidence=(
            (
                EvidenceKind.RAW,
                {"package": "com.squareup.retrofit2:retrofit", "total_advisories": 1},
            ),
        ),
    )
    db_session.commit()

    detail = get_binary(db_session, org.id, asset.id)
    assert detail.findings_truncated is True

    by_comp = {(c.name, c.version): c for c in detail.components.native_components}
    assert by_comp[("OpenSSL", "1.1.1k")].finding_id == openssl_finding.id
    assert by_comp[("OpenSSL", "1.1.1k")].cve_count == 3
    assert by_comp[("OpenSSL", "3.0.14")].finding_id is None
    assert by_comp[("OpenSSL", None)].finding_id is None
    assert by_comp[("zlib", "1.2.11")].finding_id is None

    by_sdk = {s.name: s for s in detail.components.android_sdks}
    assert by_sdk["OkHttp"].finding_id == okhttp_finding.id
    assert by_sdk["OkHttp"].vulnerable is True
    assert by_sdk["OkHttp"].advisory_count == 2
    assert by_sdk["Retrofit"].finding_id is None
    assert by_sdk["Retrofit"].vulnerable is False


def test_version_history_bfs_excludes_visited_nodes_near_limit(db_session: Session) -> None:
    org = _org(db_session, "bfs-org")
    # Build a chain of 26 native builds (exceeding MAX_VERSIONS = 25); walking backward from the
    # newest must stay deterministic and never re-fetch visited nodes into the remaining budget.
    assets: list[Asset] = []
    for idx in range(26):
        digest_hex = f"{idx:064x}"
        prev_id = str(assets[-1].id) if assets else None
        upload: dict[str, object] = {"filename": f"app-{idx}.bin", "format_hint": "elf"}
        if prev_id is not None:
            upload["previous_asset_id"] = prev_id
        asset = record_asset(
            db_session, org.id, AssetType.BINARY, f"sha256:{digest_hex}", source=AssetSource.USER
        )
        asset.details = {"upload": upload, "binary": {"format": "elf", "slices": []}}
        asset.created_at = T0 + timedelta(minutes=idx)
        db_session.flush()
        assets.append(asset)
    db_session.commit()

    detail = get_binary(db_session, org.id, assets[-1].id)
    assert len(detail.versions) == 25
    assert [v.id for v in detail.versions] == [a.id for a in reversed(assets[1:])]

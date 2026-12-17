"""Tests for the stdlib-only Android SDK sandbox tool (`sandbox_tools/android_sdks.py`, #106)."""

import ast
import io
import json
import os
import shutil
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from attacksurf.sandbox_tools import android_sdks
from tests.archive_fixtures import make_zip
from tests.binary_fixtures import CORPUS
from tests.fixtures.binary_android.build_apks import build_app_dependencies_pb, build_minimal_dex

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
SNAPSHOT_FIXTURE = FIXTURES / "osv" / "snapshot"
APK_SDKS_FIXTURE = FIXTURES / "binary_android" / "apk_sdks.apk"


def _setup_osv_mount(tmp_path: Path, *, synced_at: str = "2026-12-01T03:45:00+00:00") -> Path:
    osv_root = tmp_path / "osv"
    snap_id = "20261201T034500Z-fixture1"
    dest = osv_root / "snapshots" / snap_id
    shutil.copytree(SNAPSHOT_FIXTURE, dest)
    meta_path = dest / "snapshot.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["synced_at"] = synced_at
    meta_path.write_text(json.dumps(meta, sort_keys=True), encoding="utf-8")
    os.symlink(f"snapshots/{snap_id}", osv_root / "current")
    return osv_root


def _write_fake_osv_scanner(
    tmp_path: Path,
    *,
    exit_code: int = 0,
    report_payload: object | None = None,
    record_invocation_to: Path | None = None,
) -> Path:
    script = tmp_path / "fake-osv-scanner.py"
    lines = [
        "#!/usr/bin/env python3",
        "import json, os, pathlib, sys",
        "args = sys.argv[1:]",
        "out_path = None",
        "for i, a in enumerate(args):",
        "    if a == '--output-file' and i + 1 < len(args):",
        "        out_path = args[i + 1]",
        "target_dir = pathlib.Path(args[-1])",
        "pom_path = target_dir / 'pom.xml'",
        "pom_text = pom_path.read_text(encoding='utf-8') if pom_path.exists() else ''",
    ]
    if record_invocation_to is not None:
        lines.extend(
            [
                f"with open({str(record_invocation_to)!r}, 'w', encoding='utf-8') as f:",
                "    json.dump({'args': args, 'env': dict(os.environ), 'pom': pom_text}, f)",
            ]
        )
    if report_payload is not None:
        lines.extend(
            [
                "if out_path:",
                "    with open(out_path, 'w', encoding='utf-8') as f:",
                f"        json.dump({report_payload!r}, f)",
            ]
        )
    lines.append(f"sys.exit({exit_code})")
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    script.chmod(0o755)
    return script


def test_android_sdks_imports_only_stdlib_and_sandbox_tools() -> None:
    source = Path(android_sdks.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.startswith("attacksurf.sandbox_tools"):
                continue
            imported.add(node.module.split(".")[0])
    assert imported <= sys.stdlib_module_names


@pytest.mark.parametrize(("corpus_key", "expected_fmt"), [("elf64-le", "elf"), ("app.ipa", "ipa")])
def test_non_apk_formats_pass_through_without_osv_db(
    tmp_path: Path, corpus_key: str, expected_fmt: str
) -> None:
    artifact = tmp_path / "binary"
    artifact.write_bytes(CORPUS[corpus_key])
    rc, payload = android_sdks.analyze_android_sdks(
        artifact,
        scratch_dir=tmp_path / "scratch",
        osv_bin=tmp_path / "missing-osv",
        osv_db_dir=tmp_path / "missing-db",
    )
    assert rc == android_sdks.EXIT_OK
    assert payload == {
        "version": 1,
        "status": "ok",
        "format": expected_fmt,
        "android_sdks": None,
    }


def test_apk_sdks_fixture_extracts_all_channels_and_runs_offline_osv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    osv_mount = _setup_osv_mount(tmp_path)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    inv_path = tmp_path / "inv.json"
    recorded_report = {
        "results": [
            {
                "source": {"path": str(scratch / "osv" / "pom.xml"), "type": "lockfile"},
                "packages": [
                    {
                        "groups": [{"ids": ["GHSA-3cqm-mf7h-prrj"], "max_severity": "7.5"}],
                        "package": {
                            "ecosystem": "Maven",
                            "name": "com.squareup.okhttp3:okhttp",
                            "version": "4.9.1",
                        },
                        "vulnerabilities": [
                            {
                                "id": "GHSA-3cqm-mf7h-prrj",
                                "aliases": ["CVE-2021-0341"],
                                "summary": "Square OkHttp can accept the wrong certificate",
                                "severity": [
                                    {
                                        "type": "CVSS_V3",
                                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                    }
                                ],
                                "affected": [
                                    {
                                        "package": {
                                            "ecosystem": "Maven",
                                            "name": "com.squareup.okhttp3:okhttp",
                                        },
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "4.9.2"},
                                                ],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    fake_bin = _write_fake_osv_scanner(
        tmp_path, exit_code=1, report_payload=recorded_report, record_invocation_to=inv_path
    )
    monkeypatch.setenv("HTTP_PROXY", "http://evil.invalid:8080")

    rc, payload = android_sdks.analyze_android_sdks(
        APK_SDKS_FIXTURE,
        scratch_dir=scratch,
        osv_bin=fake_bin,
        osv_db_dir=osv_mount,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    )

    assert rc == android_sdks.EXIT_OK
    assert payload["format"] == "apk"
    data = payload["android_sdks"]
    assert data["build_metadata"]["agp_version"] == "8.3.1"
    by_pkg = {sdk["package"]: sdk for sdk in data["sdks"]}
    assert by_pkg["com.squareup.okhttp3:okhttp"]["versions"] == ["4.9.1"]
    assert set(by_pkg["com.squareup.okhttp3:okhttp"]["sources"]) == {
        "dex_package",
        "meta_inf_version",
    }
    assert by_pkg["com.squareup.retrofit2:retrofit"]["versions"] == ["2.9.0"]
    assert set(by_pkg["com.squareup.retrofit2:retrofit"]["sources"]) == {
        "dex_package",
        "gradle_metadata",
    }
    assert by_pkg["com.google.code.gson:gson"]["versions"] == ["2.10.1"]
    assert by_pkg["com.google.android.gms:play-services-ads"]["versions"] == ["22.6.0"]
    assert by_pkg["com.google.android.gms:play-services-ads"]["is_tracker"] is True
    assert by_pkg["com.google.firebase:firebase-analytics"]["is_tracker"] is True
    assert by_pkg["com.appsflyer:af-android-sdk"]["is_tracker"] is True
    assert len(data["vulnerable_packages"]) == 1
    assert data["vulnerable_packages"][0]["name"] == "com.squareup.okhttp3:okhttp"

    inv = json.loads(inv_path.read_text(encoding="utf-8"))
    assert "--offline" in inv["args"]
    assert "--no-resolve" in inv["args"]
    assert "java/pomxml" in inv["args"]
    assert "HTTP_PROXY" not in inv["env"]
    assert "<groupId>com.squareup.okhttp3</groupId>" in inv["pom"]
    assert "<version>4.9.1</version>" in inv["pom"]
    assert not (scratch / "osv").exists()
    assert not (scratch / "report.json").exists()


def test_version_stem_and_metadata_variants(tmp_path: Path) -> None:
    osv_mount = _setup_osv_mount(tmp_path)
    fake_bin = _write_fake_osv_scanner(tmp_path, exit_code=0, report_payload={"results": []})
    dex = build_minimal_dex(["Lio/sentry/Sentry;", "Lio/branch/referral/Branch;"])
    deps_pb = build_app_dependencies_pb([("io.sentry", "sentry-android", "7.0.0")])
    apk = tmp_path / "variants.apk"
    apk.write_bytes(
        make_zip(
            [
                ("AndroidManifest.xml", b"manifest"),
                ("classes2.dex", dex),
                ("META-INF/okhttp.version", b"4.12.0\n"),
                ("META-INF/kotlinx_coroutines_core.version", b"1.8.0\n"),
                ("META-INF/com.example_corp.sdk_my_lib.version", b"2.3.4\n"),
                ("META-INF/bad_entry.version", b"not a version!\n"),
                (
                    "META-INF/maven/org.bouncycastle/bcprov-jdk15on/pom.properties",
                    b"version=1.70\n",
                ),
                ("firebase-analytics.properties", b"version=21.5.0\nclient=firebase-analytics\n"),
                ("META-INF/com/android/build/gradle/dependencies.pb", deps_pb),
                (
                    "kotlin-tooling-metadata.json",
                    json.dumps(
                        {
                            "buildSystem": "Gradle",
                            "buildSystemVersion": "8.7",
                            "kotlinVersion": "1.9.23",
                        }
                    ).encode("utf-8"),
                ),
            ]
        )
    )
    rc, payload = android_sdks.analyze_android_sdks(
        apk,
        scratch_dir=tmp_path / "scratch",
        osv_bin=fake_bin,
        osv_db_dir=osv_mount,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    )

    assert rc == android_sdks.EXIT_OK
    data = payload["android_sdks"]
    assert data["build_metadata"] == {
        "agp_version": None,
        "build_system": "Gradle",
        "build_system_version": "8.7",
        "kotlin_version": "1.9.23",
    }
    by_pkg = {sdk["package"]: sdk for sdk in data["sdks"]}
    assert by_pkg["com.squareup.okhttp3:okhttp"]["versions"] == ["4.12.0"]
    assert by_pkg["org.jetbrains.kotlinx:kotlinx-coroutines-core"]["versions"] == ["1.8.0"]
    assert by_pkg["com.example_corp.sdk:my_lib"]["versions"] == ["2.3.4"]
    assert by_pkg["org.bouncycastle:bcprov-jdk15on"]["versions"] == ["1.70"]
    assert by_pkg["com.google.firebase:firebase-analytics"]["versions"] == ["21.5.0"]
    assert by_pkg["io.sentry:sentry-android"]["versions"] == ["7.0.0"]
    assert by_pkg["io.branch.sdk.android:library"]["versions"] == []


def test_osv_db_missing_or_stale_fails_closed(tmp_path: Path) -> None:
    rc_missing, payload_missing = android_sdks.analyze_android_sdks(
        APK_SDKS_FIXTURE,
        scratch_dir=tmp_path / "scratch1",
        osv_bin=tmp_path / "unused",
        osv_db_dir=tmp_path / "no-such-osv",
    )
    assert rc_missing == android_sdks.EXIT_ERROR
    assert payload_missing == {"version": 1, "status": "error", "reason": "osv_db_unavailable"}

    osv_mount = _setup_osv_mount(tmp_path, synced_at="2026-11-01T00:00:00+00:00")
    rc_stale, payload_stale = android_sdks.analyze_android_sdks(
        APK_SDKS_FIXTURE,
        scratch_dir=tmp_path / "scratch2",
        osv_bin=tmp_path / "unused",
        osv_db_dir=osv_mount,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    )
    assert rc_stale == android_sdks.EXIT_ERROR
    assert payload_stale == {"version": 1, "status": "error", "reason": "osv_db_stale"}


def test_zip_security_guards_reject_symlinks_traversal_and_encrypted_entries(
    tmp_path: Path,
) -> None:
    osv_mount = _setup_osv_mount(tmp_path)
    fake_bin = _write_fake_osv_scanner(tmp_path, exit_code=0, report_payload={"results": []})

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"m")
        sym = zipfile.ZipInfo("META-INF/evil.version")
        sym.external_attr = (0o120777) << 16
        zf.writestr(sym, b"/etc/passwd")
    symlink_apk = tmp_path / "symlink.apk"
    symlink_apk.write_bytes(buf.getvalue())

    rc_sym, out_sym = android_sdks.analyze_android_sdks(
        symlink_apk,
        scratch_dir=tmp_path / "scratch_sym",
        osv_bin=fake_bin,
        osv_db_dir=osv_mount,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    )
    assert rc_sym == android_sdks.EXIT_REJECTED
    assert out_sym == {"version": 1, "status": "rejected", "reason": "corrupt_binary"}

    trav_buf = io.BytesIO()
    with zipfile.ZipFile(trav_buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"m")
        zf.writestr("../escape.version", b"1.0.0")
    trav_apk = tmp_path / "trav.apk"
    trav_apk.write_bytes(trav_buf.getvalue())

    rc_trav, out_trav = android_sdks.analyze_android_sdks(
        trav_apk,
        scratch_dir=tmp_path / "scratch_trav",
        osv_bin=fake_bin,
        osv_db_dir=osv_mount,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    )
    assert rc_trav == android_sdks.EXIT_REJECTED
    assert out_trav == {"version": 1, "status": "rejected", "reason": "corrupt_binary"}


def test_parse_maven_library_proto_skips_unknown_fields() -> None:
    def varint(n: int) -> bytes:
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            if n:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    # Include varint(9), fixed64(10), fixed32(11), and packaging(3) before version(5).
    maven_msg = (
        varint((9 << 3) | 0)
        + varint(42)
        + varint((10 << 3) | 1)
        + b"\x00" * 8
        + varint((11 << 3) | 5)
        + b"\x00" * 4
        + varint((1 << 3) | 2)
        + varint(len(b"com.example"))
        + b"com.example"
        + varint((2 << 3) | 2)
        + varint(len(b"demo"))
        + b"demo"
        + varint((3 << 3) | 2)
        + varint(len(b"aar"))
        + b"aar"
        + varint((5 << 3) | 2)
        + varint(len(b"1.2.3"))
        + b"1.2.3"
    )
    assert android_sdks._parse_maven_library_proto(maven_msg) == ("com.example", "demo", "1.2.3")


def test_oversized_entries_and_read_limits_reject_instead_of_skipping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    osv_mount = _setup_osv_mount(tmp_path)
    fake_bin = _write_fake_osv_scanner(tmp_path, exit_code=0, report_payload={"results": []})
    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)

    # 1. Metadata entry exceeding its per-entry byte limit.
    big_meta_apk = tmp_path / "big_meta.apk"
    big_meta_apk.write_bytes(
        make_zip(
            [
                ("AndroidManifest.xml", b"m"),
                (
                    "META-INF/com.example_lib.version",
                    b"1.0.0\n" + b"a" * android_sdks.MAX_VERSION_FILE_BYTES,
                ),
            ]
        )
    )
    rc, out = android_sdks.analyze_android_sdks(
        big_meta_apk,
        scratch_dir=tmp_path / "s_meta",
        osv_bin=fake_bin,
        osv_db_dir=osv_mount,
        now=now,
    )
    assert rc == android_sdks.EXIT_REJECTED
    assert out == {"version": 1, "status": "rejected", "reason": "input_too_large"}

    # 2. DEX file exceeding MAX_DEX_BYTES (and cumulative read budget exhausted).
    dex_apk = tmp_path / "big_dex.apk"
    dex_apk.write_bytes(
        make_zip([("AndroidManifest.xml", b"m"), ("classes.dex", b"dex\n035\x00" + b"A" * 512)])
    )
    with monkeypatch.context() as mp:
        mp.setattr(android_sdks, "MAX_DEX_BYTES", 64)
        rc_dex, out_dex = android_sdks.analyze_android_sdks(
            dex_apk,
            scratch_dir=tmp_path / "s_dex_cap",
            osv_bin=fake_bin,
            osv_db_dir=osv_mount,
            now=now,
        )
    assert rc_dex == android_sdks.EXIT_REJECTED
    assert out_dex == {"version": 1, "status": "rejected", "reason": "input_too_large"}

    with monkeypatch.context() as mp:
        mp.setattr(android_sdks, "MAX_TOTAL_READ_BYTES", 64)
        rc_budget, out_budget = android_sdks.analyze_android_sdks(
            dex_apk,
            scratch_dir=tmp_path / "s_budget",
            osv_bin=fake_bin,
            osv_db_dir=osv_mount,
            now=now,
        )
    assert rc_budget == android_sdks.EXIT_REJECTED
    assert out_budget == {"version": 1, "status": "rejected", "reason": "input_too_large"}

    # 3. DEX count exceeding MAX_DEX_FILES.
    many_dex_apk = tmp_path / "many_dex.apk"
    many_dex_apk.write_bytes(
        make_zip(
            [
                ("AndroidManifest.xml", b"m"),
                ("classes.dex", b"dex\n035\x00"),
                ("classes2.dex", b"dex\n035\x00"),
            ]
        )
    )
    with monkeypatch.context() as mp:
        mp.setattr(android_sdks, "MAX_DEX_FILES", 1)
        rc_count, out_count = android_sdks.analyze_android_sdks(
            many_dex_apk,
            scratch_dir=tmp_path / "s_dex_count",
            osv_bin=fake_bin,
            osv_db_dir=osv_mount,
            now=now,
        )
    assert rc_count == android_sdks.EXIT_REJECTED
    assert out_count == {"version": 1, "status": "rejected", "reason": "input_too_large"}

    # 4. DEX type_ids exceeding MAX_DEX_TYPES.
    type_dex_apk = tmp_path / "many_types.apk"
    type_dex_apk.write_bytes(
        make_zip(
            [
                ("AndroidManifest.xml", b"m"),
                ("classes.dex", build_minimal_dex(["La/A;", "Lb/B;", "Lc/C;"])),
            ]
        )
    )
    with monkeypatch.context() as mp:
        mp.setattr(android_sdks, "MAX_DEX_TYPES", 2)
        rc_types, out_types = android_sdks.analyze_android_sdks(
            type_dex_apk,
            scratch_dir=tmp_path / "s_dex_types",
            osv_bin=fake_bin,
            osv_db_dir=osv_mount,
            now=now,
        )
    assert rc_types == android_sdks.EXIT_REJECTED
    assert out_types == {"version": 1, "status": "rejected", "reason": "input_too_large"}

    # 5. Protobuf field count exceeding MAX_PROTO_FIELDS.
    pb_apk = tmp_path / "many_pb_fields.apk"
    pb_apk.write_bytes(
        make_zip(
            [
                ("AndroidManifest.xml", b"m"),
                (
                    "META-INF/com/android/build/gradle/dependencies.pb",
                    build_app_dependencies_pb([("com.example", "a", "1.0.0")]),
                ),
            ]
        )
    )
    with monkeypatch.context() as mp:
        mp.setattr(android_sdks, "MAX_PROTO_FIELDS", 1)
        rc_pb, out_pb = android_sdks.analyze_android_sdks(
            pb_apk,
            scratch_dir=tmp_path / "s_pb",
            osv_bin=fake_bin,
            osv_db_dir=osv_mount,
            now=now,
        )
    assert rc_pb == android_sdks.EXIT_REJECTED
    assert out_pb == {"version": 1, "status": "rejected", "reason": "input_too_large"}


def test_maven_query_and_version_overflow_rejects_too_many_packages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    osv_mount = _setup_osv_mount(tmp_path)
    fake_bin = _write_fake_osv_scanner(tmp_path, exit_code=0, report_payload={"results": []})
    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)

    pb_two = build_app_dependencies_pb(
        [("com.example", "one", "1.0.0"), ("com.example", "two", "2.0.0")]
    )
    pb_three = build_app_dependencies_pb(
        [
            ("com.example", "one", "1.0.0"),
            ("com.example", "two", "2.0.0"),
            ("com.example", "three", "3.0.0"),
        ]
    )
    apk_two = tmp_path / "two.apk"
    apk_two.write_bytes(
        make_zip(
            [
                ("AndroidManifest.xml", b"m"),
                ("META-INF/com/android/build/gradle/dependencies.pb", pb_two),
            ]
        )
    )
    apk_three = tmp_path / "three.apk"
    apk_three.write_bytes(
        make_zip(
            [
                ("AndroidManifest.xml", b"m"),
                ("META-INF/com/android/build/gradle/dependencies.pb", pb_three),
            ]
        )
    )

    with monkeypatch.context() as mp:
        mp.setattr(android_sdks, "MAX_PACKAGES", 2)
        rc_ok, out_ok = android_sdks.analyze_android_sdks(
            apk_two,
            scratch_dir=tmp_path / "s_two",
            osv_bin=fake_bin,
            osv_db_dir=osv_mount,
            now=now,
        )
        assert rc_ok == android_sdks.EXIT_OK
        assert len(out_ok["android_sdks"]["sdks"]) == 2

        rc_over, out_over = android_sdks.analyze_android_sdks(
            apk_three,
            scratch_dir=tmp_path / "s_three",
            osv_bin=fake_bin,
            osv_db_dir=osv_mount,
            now=now,
        )
        assert rc_over == android_sdks.EXIT_REJECTED
        assert out_over == {"version": 1, "status": "rejected", "reason": "too_many_packages"}

    # Exceeding MAX_VERSIONS_PER_SDK for one package also fails closed.
    apk_many_vers = tmp_path / "many_vers.apk"
    apk_many_vers.write_bytes(
        make_zip(
            [
                ("AndroidManifest.xml", b"m"),
                ("META-INF/com/android/build/gradle/dependencies.pb", pb_three),
                (
                    "META-INF/maven/com.example/one/pom.properties",
                    b"groupId=com.example\nartifactId=one\nversion=1.0.1\n",
                ),
            ]
        )
    )
    with monkeypatch.context() as mp:
        mp.setattr(android_sdks, "MAX_VERSIONS_PER_SDK", 1)
        rc_ver, out_ver = android_sdks.analyze_android_sdks(
            apk_many_vers,
            scratch_dir=tmp_path / "s_vers",
            osv_bin=fake_bin,
            osv_db_dir=osv_mount,
            now=now,
        )
    assert rc_ver == android_sdks.EXIT_REJECTED
    assert out_ver == {"version": 1, "status": "rejected", "reason": "too_many_packages"}


def test_maven_coordinates_preserve_exact_case_while_merging_catalog_sdks(
    tmp_path: Path,
) -> None:
    osv_mount = _setup_osv_mount(tmp_path)
    inv_path = tmp_path / "inv.json"
    fake_bin = _write_fake_osv_scanner(
        tmp_path,
        exit_code=1,
        report_payload={
            "results": [
                {
                    "source": {"path": "pom.xml", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {
                                "ecosystem": "Maven",
                                "name": "com.example:client",
                                "version": "9.0.0",
                            },
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-0000-0000-0001",
                                    "aliases": [],
                                    "summary": "Lowercase artifact bug",
                                }
                            ],
                        }
                    ],
                }
            ]
        },
        record_invocation_to=inv_path,
    )
    dex = build_minimal_dex(["Lcom/onesignal/OneSignal;"])
    deps_pb = build_app_dependencies_pb(
        [
            ("com.example", "Client", "1.0.0"),
            ("com.example", "client", "9.0.0"),
            ("com.onesignal", "OneSignal", "5.1.0"),
        ]
    )
    apk = tmp_path / "case_sensitive.apk"
    apk.write_bytes(
        make_zip(
            [
                ("AndroidManifest.xml", b"m"),
                ("classes.dex", dex),
                ("META-INF/com/android/build/gradle/dependencies.pb", deps_pb),
            ]
        )
    )
    rc, payload = android_sdks.analyze_android_sdks(
        apk,
        scratch_dir=tmp_path / "s_case",
        osv_bin=fake_bin,
        osv_db_dir=osv_mount,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    )

    assert rc == android_sdks.EXIT_OK
    by_pkg = {sdk["package"]: sdk for sdk in payload["android_sdks"]["sdks"]}
    assert by_pkg["com.example:Client"]["versions"] == ["1.0.0"]
    assert by_pkg["com.example:client"]["versions"] == ["9.0.0"]
    assert by_pkg["com.onesignal:OneSignal"]["versions"] == ["5.1.0"]
    assert by_pkg["com.onesignal:OneSignal"]["is_tracker"] is True
    assert set(by_pkg["com.onesignal:OneSignal"]["sources"]) == {
        "dex_package",
        "gradle_metadata",
    }

    inv = json.loads(inv_path.read_text(encoding="utf-8"))
    assert "<artifactId>Client</artifactId>" in inv["pom"]
    assert "<artifactId>client</artifactId>" in inv["pom"]
    assert "<version>1.0.0</version>" in inv["pom"]
    assert "<version>9.0.0</version>" in inv["pom"]

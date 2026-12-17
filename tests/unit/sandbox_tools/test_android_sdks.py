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

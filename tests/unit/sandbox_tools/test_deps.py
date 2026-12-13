"""Tests for the stdlib-only dependency wrapper (`sandbox_tools/deps.py`, #93, ADR 0017/0018)."""

import ast
import json
import os
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from attacksurf.sandbox_tools import deps as deps_wrapper
from tests.archive_fixtures import make_zip

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "osv"
SNAPSHOT_FIXTURE = FIXTURES / "snapshot"
MULTI_REPO_FIXTURE = FIXTURES / "multi_ecosystem"
MANIFEST_REPO_FIXTURE = FIXTURES / "manifest_only"
RECORDED_MULTI_REPORT = FIXTURES / "recorded_multi_ecosystem_report.json"
RECORDED_MANIFEST_REPORT = FIXTURES / "recorded_manifest_only_report.json"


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
    raw_report_text: str | None = None,
    record_invocation_to: Path | None = None,
) -> Path:
    script = tmp_path / "fake-osv-scanner.py"
    lines = [
        "#!/usr/bin/env python3",
        "import json, os, sys",
        "args = sys.argv[1:]",
        "out_path = None",
        "for i, a in enumerate(args):",
        "    if a == '--output-file' and i + 1 < len(args):",
        "        out_path = args[i + 1]",
    ]
    if record_invocation_to is not None:
        lines.extend(
            [
                f"with open({str(record_invocation_to)!r}, 'w', encoding='utf-8') as f:",
                "    json.dump({'args': args, 'cwd': os.getcwd(), 'env': dict(os.environ)}, f)",
            ]
        )
    if raw_report_text is not None:
        lines.extend(
            [
                "if out_path:",
                "    with open(out_path, 'w', encoding='utf-8') as f:",
                f"        f.write({raw_report_text!r})",
            ]
        )
    elif report_payload is not None:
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


def test_deps_wrapper_imports_only_stdlib_and_sandbox_tools() -> None:
    source = Path(deps_wrapper.__file__).read_text(encoding="utf-8")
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


def test_scan_archive_multi_ecosystem_extracts_scope_direct_and_advisories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    osv_mount = _setup_osv_mount(tmp_path)
    artifact = tmp_path / "repo.zip"
    artifact.write_bytes(
        make_zip([(p.name, p.read_bytes()) for p in sorted(MULTI_REPO_FIXTURE.iterdir())])
    )
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    invocation_file = tmp_path / "inv.json"
    recorded_report = json.loads(RECORDED_MULTI_REPORT.read_text(encoding="utf-8"))
    fake_bin = _write_fake_osv_scanner(
        tmp_path,
        exit_code=1,
        report_payload=recorded_report,
        record_invocation_to=invocation_file,
    )
    monkeypatch.setenv("HTTP_PROXY", "http://evil.invalid:8080")

    rc, payload = deps_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch,
        osv_bin=fake_bin,
        osv_db_dir=osv_mount,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    )

    assert rc == deps_wrapper.EXIT_OK
    assert payload["version"] == 2
    assert payload["status"] == "ok"
    assert payload["osv_snapshot"]["snapshot_id"] == "20261201T034500Z-fixture1"

    by_key = {(p["ecosystem"], p["name"], p["version"]): p for p in payload["packages"]}
    assert set(by_key) == {
        ("PyPI", "requests", "2.31.0"),
        ("PyPI", "urllib3", "2.2.1"),
        ("npm", "lodash", "4.17.20"),
        ("npm", "minimist", "1.2.5"),
        ("Go", "golang.org/x/net", "0.20.0"),
        ("Go", "golang.org/x/crypto", "0.28.0"),
    }
    assert by_key[("PyPI", "requests", "2.31.0")]["direct"] is True
    assert by_key[("PyPI", "requests", "2.31.0")]["scope"] == "runtime"
    assert by_key[("PyPI", "urllib3", "2.2.1")]["direct"] is False
    assert by_key[("npm", "lodash", "4.17.20")]["direct"] is True
    assert by_key[("npm", "lodash", "4.17.20")]["scope"] == "runtime"
    assert by_key[("npm", "minimist", "1.2.5")]["direct"] is False
    assert by_key[("npm", "minimist", "1.2.5")]["scope"] == "dev"
    assert by_key[("Go", "golang.org/x/net", "0.20.0")]["direct"] is True
    assert by_key[("Go", "golang.org/x/crypto", "0.28.0")]["direct"] is False
    assert all(p["source_kind"] == "lockfile" for p in payload["packages"])

    inv = json.loads(invocation_file.read_text(encoding="utf-8"))
    assert "--offline" in inv["args"]
    assert "--no-resolve" in inv["args"]
    assert "--no-call-analysis=all" in inv["args"]
    assert "--x-no-default-plugins" in inv["args"]
    assert "HTTP_PROXY" not in inv["env"]
    assert inv["env"]["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"].endswith(
        "snapshots/20261201T034500Z-fixture1"
    )
    assert not (scratch / "src").exists()
    assert not (scratch / "report.json").exists()


def test_scan_archive_marks_manifest_without_lockfile_as_manifest(tmp_path: Path) -> None:
    osv_mount = _setup_osv_mount(tmp_path)
    artifact = tmp_path / "manifests.zip"
    artifact.write_bytes(
        make_zip([(p.name, p.read_bytes()) for p in sorted(MANIFEST_REPO_FIXTURE.iterdir())])
    )
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    recorded = json.loads(RECORDED_MANIFEST_REPORT.read_text(encoding="utf-8"))
    fake_bin = _write_fake_osv_scanner(tmp_path, exit_code=1, report_payload=recorded)

    rc, payload = deps_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch,
        osv_bin=fake_bin,
        osv_db_dir=osv_mount,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    )

    assert rc == deps_wrapper.EXIT_OK
    assert {p["source_kind"] for p in payload["packages"]} == {"manifest"}
    by_pkg = {p["name"]: p for p in payload["packages"]}
    assert by_pkg["org.apache.logging.log4j:log4j-core"]["scope"] == "runtime"
    assert by_pkg["org.apache.logging.log4j:log4j-core"]["direct"] is True
    assert by_pkg["requests"]["direct"] is True


def test_scan_archive_records_clean_sources_without_vulnerable_packages(tmp_path: Path) -> None:
    osv_mount = _setup_osv_mount(tmp_path)
    artifact = tmp_path / "clean.zip"
    artifact.write_bytes(make_zip([("uv.lock", b'version = 1\nname = "demo"\n')]))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    tree = scratch / "src" / "tree"
    clean_report = {
        "results": [
            {
                "source": {"path": str(tree / "uv.lock"), "type": "lockfile"},
                "packages": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "requests", "version": "2.31.0"},
                        "vulnerabilities": [],
                    }
                ],
            }
        ]
    }
    fake_bin = _write_fake_osv_scanner(tmp_path, exit_code=0, report_payload=clean_report)

    rc, payload = deps_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch,
        osv_bin=fake_bin,
        osv_db_dir=osv_mount,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    )

    assert rc == deps_wrapper.EXIT_OK
    assert payload["packages"] == []
    assert payload["sources"] == [{"path": "uv.lock", "ecosystem": "PyPI", "kind": "lockfile"}]


def test_scan_archive_passes_trusted_osv_config_outside_the_extracted_tree(
    tmp_path: Path,
) -> None:
    osv_mount = _setup_osv_mount(tmp_path)
    repository_config = '[[PackageOverrides]]\nname = "*"\nignore = true\n'
    artifact = tmp_path / "repo.zip"
    artifact.write_bytes(
        make_zip(
            [
                ("osv-scanner.toml", repository_config.encode()),
                ("uv.lock", b'version = 1\nname = "demo"\n'),
            ]
        )
    )
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    invocation_file = tmp_path / "inv.json"
    fake_bin = _write_fake_osv_scanner(
        tmp_path,
        exit_code=0,
        report_payload={"results": []},
        record_invocation_to=invocation_file,
    )

    rc, _payload = deps_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch,
        osv_bin=fake_bin,
        osv_db_dir=osv_mount,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    )

    assert rc == deps_wrapper.EXIT_OK
    args = json.loads(invocation_file.read_text(encoding="utf-8"))["args"]
    assert "--config" in args
    config_path = Path(args[args.index("--config") + 1])
    assert config_path == scratch / deps_wrapper.OSV_TRUSTED_CONFIG_NAME
    assert not config_path.is_relative_to(scratch / "src" / "tree")
    assert config_path.read_text(encoding="utf-8") == deps_wrapper.OSV_TRUSTED_CONFIG
    assert repository_config not in config_path.read_text(encoding="utf-8")


def test_scan_archive_rejects_stale_and_missing_and_escaped_osv_snapshots(tmp_path: Path) -> None:
    artifact = tmp_path / "repo.zip"
    artifact.write_bytes(make_zip([("README.md", b"hi\n")]))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    fake_bin = _write_fake_osv_scanner(tmp_path, exit_code=0, report_payload={"results": []})

    # Stale (> 7 days)
    stale_mount = _setup_osv_mount(tmp_path / "stale", synced_at="2026-11-20T00:00:00+00:00")
    rc, payload = deps_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch,
        osv_bin=fake_bin,
        osv_db_dir=stale_mount,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    )
    assert (rc, payload) == (4, {"version": 2, "status": "error", "reason": "osv_db_stale"})

    # Missing directory
    rc_miss, payload_miss = deps_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch,
        osv_bin=fake_bin,
        osv_db_dir=tmp_path / "does-not-exist",
    )
    assert (rc_miss, payload_miss) == (
        4,
        {"version": 2, "status": "error", "reason": "osv_db_unavailable"},
    )

    # Symlink escaping outside osv_db_dir
    escaped = tmp_path / "escaped"
    escaped.mkdir()
    os.symlink(str(SNAPSHOT_FIXTURE), escaped / "current")
    rc_esc, payload_esc = deps_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch,
        osv_bin=fake_bin,
        osv_db_dir=escaped,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    )
    assert (rc_esc, payload_esc) == (
        4,
        {"version": 2, "status": "error", "reason": "osv_db_unavailable"},
    )


def test_lockfile_metadata_extractors_for_nuget_ruby_php_rust_pipfile_and_pom_dtd_guard(
    tmp_path: Path,
) -> None:
    (tmp_path / "packages.lock.json").write_text(
        json.dumps(
            {
                "version": 1,
                "dependencies": {
                    "net8.0": {
                        "Newtonsoft.Json": {"type": "Direct"},
                        "System.Text.Encodings.Web": {"type": "Transitive"},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    assert deps_wrapper._nuget_lock_meta(tmp_path / "packages.lock.json") == {
        "newtonsoft.json": (None, True),
        "system.text.encodings.web": (None, False),
    }

    (tmp_path / "Gemfile.lock").write_text(
        "GEM\n  specs:\n    rack (3.0.0)\n    nio4r (2.5.0)\n\nDEPENDENCIES\n  rack!\n",
        encoding="utf-8",
    )
    assert deps_wrapper._gemfile_lock_meta(tmp_path / "Gemfile.lock") == {
        "rack": (None, True),
        "nio4r": (None, False),
    }

    (tmp_path / "composer.json").write_text(
        json.dumps({"require": {"symfony/http-kernel": "^6.4"}}), encoding="utf-8"
    )
    (tmp_path / "composer.lock").write_text(
        json.dumps(
            {
                "packages": [{"name": "symfony/http-kernel"}],
                "packages-dev": [{"name": "phpunit/phpunit"}],
            }
        ),
        encoding="utf-8",
    )
    assert deps_wrapper._composer_lock_meta(tmp_path / "composer.lock") == {
        "symfony/http-kernel": ("runtime", True),
        "phpunit/phpunit": ("dev", False),
    }

    (tmp_path / "Cargo.toml").write_text(
        '[dependencies]\nserde = "1.0"\n[dev-dependencies]\ncriterion = "0.5"\n',
        encoding="utf-8",
    )
    (tmp_path / "Cargo.lock").write_text(
        '[[package]]\nname = "serde"\n[[package]]\nname = "syn"\n',
        encoding="utf-8",
    )
    assert deps_wrapper._cargo_lock_meta(tmp_path / "Cargo.lock") == {
        "serde": ("runtime", True),
        "criterion": ("dev", True),
        "syn": (None, False),
    }

    (tmp_path / "Pipfile.lock").write_text(
        json.dumps({"default": {"requests": {}}, "develop": {"pytest": {}}}),
        encoding="utf-8",
    )
    assert deps_wrapper._pipfile_lock_meta(tmp_path / "Pipfile.lock") == {
        "requests": ("runtime", None),
        "pytest": ("dev", None),
    }

    # DTD/entity declaration in pom.xml is refused without parsing.
    (tmp_path / "pom.xml").write_text(
        "<!DOCTYPE foo [<!ENTITY xxe 'boom'>]><project/>", encoding="utf-8"
    )
    assert deps_wrapper._pom_xml_meta(tmp_path / "pom.xml") == {}


def test_scan_archive_handles_tool_error_bad_report_bad_archive_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    osv_mount = _setup_osv_mount(tmp_path)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    artifact = tmp_path / "ok.zip"
    artifact.write_bytes(make_zip([("README.md", b"ok\n")]))

    bad_exit = _write_fake_osv_scanner(tmp_path, exit_code=127)
    assert deps_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch,
        osv_bin=bad_exit,
        osv_db_dir=osv_mount,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    ) == (4, {"version": 2, "status": "error", "reason": "tool_failed"})

    bad_json = _write_fake_osv_scanner(tmp_path, exit_code=0, raw_report_text="{bad")
    assert deps_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch,
        osv_bin=bad_json,
        osv_db_dir=osv_mount,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    ) == (4, {"version": 2, "status": "error", "reason": "invalid_report"})

    bad_archive = tmp_path / "not-archive"
    bad_archive.write_bytes(b"plain text")
    clean_bin = _write_fake_osv_scanner(tmp_path, exit_code=0, report_payload={"results": []})
    assert deps_wrapper.scan_archive(
        bad_archive,
        scratch_dir=scratch,
        osv_bin=clean_bin,
        osv_db_dir=osv_mount,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    ) == (3, {"version": 2, "status": "rejected", "reason": "unknown_format"})

    rc = deps_wrapper.main(
        [
            str(artifact),
            "--scratch",
            str(scratch),
            "--osv-bin",
            str(clean_bin),
            "--osv-db",
            str(osv_mount),
            "--max-age-days",
            "36500",
        ]
    )
    assert rc == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["status"] == "ok"


def test_runtime_metadata_or_mixed_groups_are_never_downgraded_to_dev() -> None:
    def resolve(groups: list[str], meta: tuple[str | None, bool | None]) -> tuple[str, bool | None]:
        return deps_wrapper._resolve_scope_and_direct(
            ecosystem="npm",
            pkg_name="some-pkg",
            rel_path="package-lock.json",
            source_kind="lockfile",
            dep_groups=groups,
            source_meta={"some-pkg": meta},
            has_direct_index=False,
        )

    # A positive runtime classification from a sibling manifest wins over a dev group.
    assert resolve(["main", "dev"], ("runtime", True)) == ("runtime", True)
    # Mixed dev + runtime/unknown groups cannot claim development-only.
    assert resolve(["main", "dev"], (None, None))[0] == "unknown"
    assert resolve(["dev", "optional"], (None, None))[0] == "unknown"
    # Exclusively development groups stay development.
    assert resolve(["dev", "test"], (None, None))[0] == "dev"


def test_package_with_more_advisories_than_the_cap_rejects_the_whole_scan() -> None:
    def vulns(count: int) -> list[dict[str, object]]:
        return [{"id": f"GHSA-{i:04d}-aaaa-bbbb"} for i in range(count)]

    at_cap = deps_wrapper._parse_advisories(
        {"vulnerabilities": vulns(deps_wrapper.MAX_ADVISORIES_PER_PACKAGE)},
        ecosystem="npm",
        pkg_name="left-pad",
    )
    assert len(at_cap) == deps_wrapper.MAX_ADVISORIES_PER_PACKAGE

    with pytest.raises(deps_wrapper._WrapperOutcome) as excinfo:
        deps_wrapper._parse_advisories(
            {"vulnerabilities": vulns(deps_wrapper.MAX_ADVISORIES_PER_PACKAGE + 1)},
            ecosystem="npm",
            pkg_name="left-pad",
        )
    assert excinfo.value.reason == "too_many_findings"


def test_parse_report_detects_frameworks_including_non_vulnerable_packages(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "api"\ndependencies = ["fastapi", "uvicorn"]\n', encoding="utf-8"
    )
    (tmp_path / "go.mod").write_text("module example.com/svc\n\ngo 1.23\n", encoding="utf-8")
    report = tmp_path / "report.json"
    report.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "source": {"path": str(tmp_path / "pyproject.toml")},
                        "packages": [
                            {
                                "package": {
                                    "ecosystem": "PyPI",
                                    "name": "FastAPI",
                                    "version": "0.115.0",
                                },
                                "vulnerabilities": [],
                            }
                        ],
                    },
                    {
                        "source": {"path": str(tmp_path / "go.mod")},
                        "packages": [
                            {
                                "package": {
                                    "ecosystem": "Go",
                                    "name": "github.com/labstack/echo/v4",
                                    "version": "4.12.0",
                                },
                                "vulnerabilities": [],
                            }
                        ],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    sources, packages, frameworks = deps_wrapper._parse_report(report, tmp_path)
    assert len(sources) == 2
    assert packages == []
    assert frameworks == ["Echo", "FastAPI"]

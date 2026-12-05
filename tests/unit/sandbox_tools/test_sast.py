"""Tests for the stdlib-only SAST wrapper (`sandbox_tools/sast.py`, #94)."""

import io
import json
import secrets
import stat
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

import yaml

from attacksurf.sandbox_tools import sast as sast_wrapper
from attacksurf.scanners.code.sast_output import ALLOWED_SAST_RULES

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "src"
RULES_DIR = ROOT / "sandbox" / "images" / "opengrep" / "rules"
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "code_sast"
MULTI_LANG_REPORT = FIXTURES_DIR / "opengrep_reports" / "multi_language.json"
_AWS_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def _zip_bytes(entries: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _write_fake_opengrep(
    tmp_path: Path,
    *,
    report: dict[str, Any] | str | None = None,
    exit_code: int = 0,
    record_args: Path | None = None,
    record_tree: Path | None = None,
) -> Path:
    """Create an executable Python shim mimicking `opengrep scan ... --output <path>`."""
    script = tmp_path / "fake-opengrep"
    report_json = (
        json.dumps(report) if isinstance(report, dict) else (report if report is not None else "")
    )
    body = [
        f"#!{sys.executable}",
        "import json, os, pathlib, sys",
        "args = sys.argv[1:]",
    ]
    if record_args is not None:
        body.append(f"pathlib.Path({str(record_args)!r}).write_text(json.dumps(args))")
    if record_tree is not None:
        body.append(
            "target = pathlib.Path(args[-1])\n"
            "found = sorted(\n"
            "    p.relative_to(target).as_posix() for p in target.rglob('*') if p.is_file()\n"
            ")\n"
            f"pathlib.Path({str(record_tree)!r}).write_text(json.dumps(found))"
        )
    if report is not None:
        body.append(
            "out = args[args.index('--output') + 1]\n"
            f"pathlib.Path(out).write_text({report_json!r}, encoding='utf-8')"
        )
    body.append(f"sys.exit({exit_code})")
    script.write_text("\n".join(body) + "\n", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return script


def test_curated_rule_files_are_valid_and_in_sync_with_rule_map() -> None:
    yaml_files = sorted(RULES_DIR.glob("*.yaml"))
    assert [f.name for f in yaml_files] == [
        "go.yaml",
        "java.yaml",
        "javascript.yaml",
        "php.yaml",
        "python.yaml",
    ]
    seen_ids: set[str] = set()
    for rule_file in yaml_files:
        doc = yaml.safe_load(rule_file.read_text(encoding="utf-8"))
        assert isinstance(doc, dict)
        assert isinstance(doc.get("rules"), list)
        for rule in doc["rules"]:
            rule_id = rule["id"]
            assert rule_id not in seen_ids, f"duplicate rule id: {rule_id}"
            seen_ids.add(rule_id)
            assert rule_id in sast_wrapper.OPENGREP_RULE_MAP, f"unmapped rule id: {rule_id}"
            catalog_rule = rule["metadata"]["attacksurf_rule"]
            assert catalog_rule in ALLOWED_SAST_RULES
            assert sast_wrapper.OPENGREP_RULE_MAP[rule_id][0] == catalog_rule

    assert seen_ids == set(sast_wrapper.OPENGREP_RULE_MAP)


def test_scan_archive_parses_recorded_multi_language_report(tmp_path: Path) -> None:
    entries: dict[str, bytes | str] = {
        "python/vuln.py": (FIXTURES_DIR / "python" / "vuln.py.fixture").read_text(encoding="utf-8"),
        "python/clean.py": (FIXTURES_DIR / "python" / "clean.py.fixture").read_text(
            encoding="utf-8"
        ),
        "javascript/vuln.js": (FIXTURES_DIR / "javascript" / "vuln.js").read_text(encoding="utf-8"),
        "javascript/prod_config.ts": (FIXTURES_DIR / "javascript" / "prod_config.ts").read_text(
            encoding="utf-8"
        ),
        "javascript/clean.js": (FIXTURES_DIR / "javascript" / "clean.js").read_text(
            encoding="utf-8"
        ),
        "go/vuln.go": (FIXTURES_DIR / "go" / "vuln.go").read_text(encoding="utf-8"),
        "go/clean.go": (FIXTURES_DIR / "go" / "clean.go").read_text(encoding="utf-8"),
        "java/Vuln.java": (FIXTURES_DIR / "java" / "Vuln.java").read_text(encoding="utf-8"),
        "java/Clean.java": (FIXTURES_DIR / "java" / "Clean.java").read_text(encoding="utf-8"),
        "php/vuln.php": (FIXTURES_DIR / "php" / "vuln.php").read_text(encoding="utf-8"),
        "php/clean.php": (FIXTURES_DIR / "php" / "clean.php").read_text(encoding="utf-8"),
    }
    artifact = tmp_path / "repo.zip"
    artifact.write_bytes(_zip_bytes(entries))
    args_log = tmp_path / "args.json"
    fake_bin = _write_fake_opengrep(
        tmp_path,
        report=json.loads(MULTI_LANG_REPORT.read_text(encoding="utf-8")),
        record_args=args_log,
    )

    exit_code, payload = sast_wrapper.scan_archive(
        artifact,
        scratch_dir=tmp_path / "scratch",
        opengrep_bin=fake_bin,
        rules_dir=RULES_DIR,
    )

    assert exit_code == sast_wrapper.EXIT_OK
    assert payload["status"] == "ok"
    assert payload["engine"] == "opengrep"
    assert payload["engine_version"] == "2.0.0"
    assert payload["findings_truncated"] is False
    assert payload["capped_rules"] == []

    by_lang: dict[str, set[str]] = {}
    for item in payload["findings"]:
        by_lang.setdefault(item["language"], set()).add(item["rule"])
        assert len(item["snippet"].splitlines()) <= sast_wrapper.MAX_SNIPPET_LINES

    for lang in ("python", "javascript", "go", "java", "php"):
        assert by_lang[lang] == ALLOWED_SAST_RULES
    assert by_lang["typescript"] == {"code.sast.debug_mode"}

    cli_args = json.loads(args_log.read_text(encoding="utf-8"))
    assert "--disable-nosem" in cli_args
    assert "--no-git-ignore" in cli_args
    assert "--exclude-minified-files" in cli_args
    assert "--jobs" in cli_args


def test_prune_tree_skips_vendored_minified_generated_large_and_ignore_files(
    tmp_path: Path,
) -> None:
    unnamed_minified = "const x=" + ("1+" * 1200) + "0;\n"
    oversized = "a = 1\n" * (sast_wrapper.MAX_SOURCE_FILE_BYTES // 5)
    artifact = tmp_path / "mixed.zip"
    artifact.write_bytes(
        _zip_bytes(
            {
                ".semgrepignore": "*\n",
                ".opengrepignore": "*\n",
                ".gitignore": "src/\n",
                "node_modules/pkg/index.js": (
                    FIXTURES_DIR / "skipped" / "node_modules" / "pkg" / "index.js"
                ).read_text(encoding="utf-8"),
                "vendor/lib/vuln.go": (
                    FIXTURES_DIR / "skipped" / "vendor" / "lib" / "vuln.go"
                ).read_text(encoding="utf-8"),
                "static/app.min.js": (FIXTURES_DIR / "skipped" / "static" / "app.min.js").read_text(
                    encoding="utf-8"
                ),
                "static/packed.js": unnamed_minified,
                "gen/service.pb.go": (FIXTURES_DIR / "skipped" / "gen" / "service.pb.go").read_text(
                    encoding="utf-8"
                ),
                "gen/header_gen.py": (
                    FIXTURES_DIR / "skipped" / "gen" / "header_gen.py.fixture"
                ).read_text(encoding="utf-8"),
                "big/huge.py": oversized,
                "src/app.py": "x = 1\n",
            }
        )
    )
    tree_log = tmp_path / "tree.json"
    fake_bin = _write_fake_opengrep(
        tmp_path,
        report={"results": [], "errors": []},
        record_tree=tree_log,
    )

    exit_code, payload = sast_wrapper.scan_archive(
        artifact,
        scratch_dir=tmp_path / "scratch",
        opengrep_bin=fake_bin,
        rules_dir=RULES_DIR,
    )

    assert exit_code == sast_wrapper.EXIT_OK
    assert payload["skipped_files"] == {
        "vendored": 2,
        "minified": 2,
        "generated": 2,
        "large": 1,
    }
    assert json.loads(tree_log.read_text(encoding="utf-8")) == ["src/app.py"]


def test_archive_with_only_skipped_files_returns_ok_without_running_opengrep(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "skipped_only.zip"
    artifact.write_bytes(
        _zip_bytes(
            {
                "node_modules/pkg/index.js": "console.log(1);\n",
                "static/bundle.min.js": "console.log(2);\n",
            }
        )
    )
    # Missing binary proves Opengrep is never invoked when zero scannable files remain.
    exit_code, payload = sast_wrapper.scan_archive(
        artifact,
        scratch_dir=tmp_path / "scratch",
        opengrep_bin=tmp_path / "does-not-exist",
        rules_dir=RULES_DIR,
    )

    assert exit_code == sast_wrapper.EXIT_OK
    assert payload["findings"] == []
    assert payload["skipped_files"] == {
        "vendored": 1,
        "minified": 1,
        "generated": 0,
        "large": 0,
    }


def test_snippet_caps_at_ten_lines_and_redacts_embedded_secrets(tmp_path: Path) -> None:
    aws_key = "AKIA" + "".join(secrets.choice(_AWS_ALPHABET) for _ in range(16))
    gh_token = "ghp_" + "a1b2c3d4e5" * 3
    db_pass = "Sup3rS3cretPass!"
    pem_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
    pem_ftr = "-----END RSA " + "PRIVATE KEY-----"
    pem_block = f"{pem_hdr}\nMIIEowIBAAKCAQEA\n{pem_ftr}"
    src_lines = [
        f"cursor.execute(f\"SELECT * FROM t WHERE k = '{aws_key}' AND u = {{uid}}\"",  # noqa: S608
        f"    # token {gh_token}",
        f"    # url https://admin:{db_pass}@db.internal:5432/prod",
        f'    password = "{db_pass}"',
        "    # Authorization: Bearer tok_super_secret_bearer_token_999",
        *[f"    # context line {i}" for i in range(1, 10)],
        ")",
    ]
    artifact = tmp_path / "secrets_in_sast.zip"
    artifact.write_bytes(_zip_bytes({"src/app.py": "\n".join(src_lines) + "\n"}))
    report = {
        "results": [
            {
                "check_id": "python-sql-injection",
                "path": "/scratch/src/tree/src/app.py",
                "start": {"line": 1, "col": 1},
                "end": {"line": len(src_lines), "col": 2},
                "extra": {
                    "message": f"SQLi near {aws_key}",
                    "metadata": {"attacksurf_rule": "code.sast.sql_injection"},
                    "lines": "\n".join(src_lines),
                },
            }
        ],
        "errors": [],
    }
    fake_bin = _write_fake_opengrep(tmp_path, report=report)

    exit_code, payload = sast_wrapper.scan_archive(
        artifact,
        scratch_dir=tmp_path / "scratch",
        opengrep_bin=fake_bin,
        rules_dir=RULES_DIR,
    )

    assert exit_code == sast_wrapper.EXIT_OK
    assert len(payload["findings"]) == 1
    finding = payload["findings"][0]
    assert finding["start_line"] == 1
    assert finding["end_line"] == len(src_lines)
    assert finding["snippet_truncated"] is True
    assert len(finding["snippet"].splitlines()) == sast_wrapper.MAX_SNIPPET_LINES

    serialized = json.dumps(payload, ensure_ascii=False)
    for raw_secret in (aws_key, gh_token, db_pass, "tok_super_secret_bearer_token_999"):
        assert raw_secret not in serialized
    assert f"{aws_key[:4]}…{aws_key[-4:]}" in finding["snippet"]
    assert "https://[redacted]@db.internal:5432/prod" in finding["snippet"]
    assert "[redacted]" in sast_wrapper.redact_snippet(pem_block)
    assert "MIIEowIBAAKCAQEA" not in sast_wrapper.redact_snippet(pem_block)


def test_redacts_quoted_dict_keys_and_multiline_pem_in_extracted_snippets(tmp_path: Path) -> None:
    bearer_secret = "opaque_super_secret_token_123"
    dict_pass = "DictPasswordSecret99!"
    pem_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
    pem_ftr = "-----END RSA " + "PRIVATE KEY-----"
    pem_body_1 = "MIIEowIBAAKCAQEAmultilinebodysecret111"
    pem_body_2 = "SecondLinePrivateKeyMaterial222"
    py_src = (
        "requests.get(\n"
        "    url,\n"
        f'    headers={{"Authorization": "Bearer {bearer_secret}"}},\n'
        f'    json={{"password": "{dict_pass}"}},\n'
        "    verify=False,\n"
        ")\n"
        f'pickle.loads(b"""{pem_hdr}\n'
        f"{pem_body_1}\n"
        f"{pem_body_2}\n"
        f'{pem_ftr}""")\n'
    )
    artifact = tmp_path / "quoted_and_pem.zip"
    artifact.write_bytes(_zip_bytes({"src/client.py": py_src}))
    scratch_dir = tmp_path / "scratch"
    client_in_tree = str(scratch_dir / "src" / "tree" / "src" / "client.py")
    report = {
        "results": [
            {
                "check_id": "python-tls-verify-disabled",
                "path": client_in_tree,
                "start": {"line": 1, "col": 1},
                "end": {"line": 6, "col": 1},
                "extra": {"message": "TLS verify disabled", "lines": ""},
            },
            {
                "check_id": "python-unsafe-deserialization",
                "path": client_in_tree,
                "start": {"line": 7, "col": 1},
                "end": {"line": 10, "col": 30},
                "extra": {"message": "Unsafe pickle", "lines": ""},
            },
        ],
        "errors": [],
    }
    fake_bin = _write_fake_opengrep(tmp_path, report=report)

    exit_code, payload = sast_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch_dir,
        opengrep_bin=fake_bin,
        rules_dir=RULES_DIR,
    )

    assert exit_code == sast_wrapper.EXIT_OK
    assert len(payload["findings"]) == 2
    serialized = json.dumps(payload, ensure_ascii=False)
    for raw in (bearer_secret, dict_pass, pem_body_1, pem_body_2):
        assert raw not in serialized
    tls = next(f for f in payload["findings"] if f["rule"] == "code.sast.tls_verify_disabled")
    assert "headers=" in tls["snippet"]
    assert f"{bearer_secret[:4]}…{bearer_secret[-4:]}" in tls["snippet"]
    assert f"{dict_pass[:4]}…{dict_pass[-4:]}" in tls["snippet"]
    deser = next(f for f in payload["findings"] if f["rule"] == "code.sast.unsafe_deserialization")
    assert deser["snippet"] == 'pickle.loads(b"""[redacted]""")'


def test_redacts_go_short_declaration_secret_in_gob_span(tmp_path: Path) -> None:
    go_secret = "opaque'private_password_123"
    escaped_secret = 'nested\\"escaped_secret_456'
    multiline_1 = "multiline_go_secret_line_one_111"
    multiline_2 = "multiline_go_secret_line_two_222"
    go_src = (
        "func handle(r *http.Request, dst any) error {\n"
        "    dec := gob.NewDecoder(r.Body)\n"
        f'    password := "{go_secret}"\n'
        f'    api_key := "{escaped_secret}"\n'
        f"    client_secret := `{multiline_1}\n"
        f"{multiline_2}`\n"
        "    _, _, _ = password, api_key, client_secret\n"
        "    return dec.Decode(dst)\n"
        "}\n"
    )
    artifact = tmp_path / "go_secret.zip"
    artifact.write_bytes(_zip_bytes({"pkg/handler.go": go_src}))
    scratch_dir = tmp_path / "scratch"
    go_in_tree = str(scratch_dir / "src" / "tree" / "pkg" / "handler.go")
    report = {
        "results": [
            {
                "check_id": "go-unsafe-deserialization",
                "path": go_in_tree,
                "start": {"line": 2, "col": 5},
                "end": {"line": 8, "col": 27},
                "extra": {"message": "Unsafe gob decode", "lines": ""},
            }
        ],
        "errors": [],
    }
    fake_bin = _write_fake_opengrep(tmp_path, report=report)

    exit_code, payload = sast_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch_dir,
        opengrep_bin=fake_bin,
        rules_dir=RULES_DIR,
    )

    assert exit_code == sast_wrapper.EXIT_OK
    assert len(payload["findings"]) == 1
    serialized = json.dumps(payload, ensure_ascii=False)
    for leaked in (go_secret, "private_password", "escaped_secret", multiline_1, multiline_2):
        assert leaked not in serialized
    assert f"{go_secret[:4]}…{go_secret[-4:]}" in payload["findings"][0]["snippet"]
    assert "client_secret := `[redacted]`" in payload["findings"][0]["snippet"]


def test_redacts_go_typed_declaration_secret_in_gob_span(tmp_path: Path) -> None:
    typed_secret = "aaaa-bbbb-cccc-dddd-eeeeeeee"
    triple_secret_1 = "python_triple_quoted_secret_line_111"
    triple_secret_2 = "python_triple_quoted_secret_line_222"
    go_src = (
        "func handle(r *http.Request, dst any) error {\n"
        "    dec := gob.NewDecoder(r.Body)\n"
        f'    var password string = "{typed_secret}"\n'
        "    _ = password\n"
        "    return dec.Decode(dst)\n"
        "}\n"
    )
    py_src = (
        "def send(url, token):\n"
        "    return requests.post(\n"
        "        url,\n"
        '        data={"password": """\n' + triple_secret_1 + "\n" + triple_secret_2 + '"""},\n'
        "        verify=False,\n"
        "    )\n"
    )
    artifact = tmp_path / "typed.zip"
    artifact.write_bytes(_zip_bytes({"pkg/handler.go": go_src, "src/client.py": py_src}))
    scratch_dir = tmp_path / "scratch"
    tree = scratch_dir / "src" / "tree"
    report = {
        "results": [
            {
                "check_id": "go-unsafe-deserialization",
                "path": str(tree / "pkg" / "handler.go"),
                "start": {"line": 2, "col": 5},
                "end": {"line": 5, "col": 27},
                "extra": {"message": "Unsafe gob decode", "lines": ""},
            },
            {
                "check_id": "python-tls-verify-disabled",
                "path": str(tree / "src" / "client.py"),
                "start": {"line": 2, "col": 12},
                "end": {"line": 8, "col": 6},
                "extra": {"message": "TLS verification disabled", "lines": ""},
            },
        ],
        "errors": [],
    }
    fake_bin = _write_fake_opengrep(tmp_path, report=report)

    exit_code, payload = sast_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch_dir,
        opengrep_bin=fake_bin,
        rules_dir=RULES_DIR,
    )

    assert exit_code == sast_wrapper.EXIT_OK
    assert len(payload["findings"]) == 2
    serialized = json.dumps(payload, ensure_ascii=False)
    for leaked in (typed_secret, "typed_password", triple_secret_1, triple_secret_2):
        assert leaked not in serialized
    snippets = {finding["path"]: finding["snippet"] for finding in payload["findings"]}
    assert (
        f'var password string = "{typed_secret[:4]}…{typed_secret[-4:]}"'
        in snippets["pkg/handler.go"]
    )
    assert 'data={"password": """[redacted]"""}' in snippets["src/client.py"]


def test_secret_redaction_stays_linear_on_long_backslash_runs() -> None:
    payload = 'password = """' + "\\" * 5000 + "\nsecret_tail_must_not_survive"
    started = time.perf_counter()

    redacted = sast_wrapper.redact_snippet(payload)

    elapsed = time.perf_counter() - started
    assert redacted == "password = [redacted]"
    assert elapsed < 2.0


def test_long_paths_sharing_prefix_remain_distinct(tmp_path: Path) -> None:
    prefix = "/".join([f"pkg_{i}_{'a' * 100}" for i in range(5)])
    path_a = f"{prefix}/service_alpha.py"
    path_b = f"{prefix}/service_beta.py"
    assert len(path_a) > sast_wrapper.MAX_FINDING_PATH_CHARS
    artifact = tmp_path / "deep.zip"
    artifact.write_bytes(_zip_bytes({path_a: "x = 1\n", path_b: "x = 1\n"}))
    scratch_dir = tmp_path / "scratch"
    tree = scratch_dir / "src" / "tree"
    report = {
        "results": [
            {
                "check_id": "python-debug-mode",
                "path": str(tree / path_a),
                "start": {"line": 1, "col": 1},
                "end": {"line": 1, "col": 6},
                "extra": {"message": "Debug mode", "lines": "DEBUG = True"},
            },
            {
                "check_id": "python-debug-mode",
                "path": str(tree / path_b),
                "start": {"line": 1, "col": 1},
                "end": {"line": 1, "col": 6},
                "extra": {"message": "Debug mode", "lines": "DEBUG = True"},
            },
        ],
        "errors": [],
    }
    fake_bin = _write_fake_opengrep(tmp_path, report=report)

    exit_code, payload = sast_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch_dir,
        opengrep_bin=fake_bin,
        rules_dir=RULES_DIR,
    )

    assert exit_code == sast_wrapper.EXIT_OK
    assert len(payload["findings"]) == 2
    paths = [f["path"] for f in payload["findings"]]
    assert len(set(paths)) == 2
    assert all(len(p) <= sast_wrapper.MAX_FINDING_PATH_CHARS for p in paths)


def test_pruned_large_file_only_archive_marks_coverage_incomplete(tmp_path: Path) -> None:
    oversized = "x = 1\n" * (sast_wrapper.MAX_SOURCE_FILE_BYTES // 5)
    artifact = tmp_path / "oversized_only.zip"
    artifact.write_bytes(_zip_bytes({"src/app.py": oversized}))

    exit_code, payload = sast_wrapper.scan_archive(
        artifact,
        scratch_dir=tmp_path / "scratch",
        opengrep_bin=tmp_path / "does-not-exist",
        rules_dir=RULES_DIR,
    )

    assert exit_code == sast_wrapper.EXIT_OK
    assert payload["findings"] == []
    assert payload["skipped_files"]["large"] == 1
    assert payload["findings_truncated"] is True


def test_opengrep_report_errors_mark_coverage_incomplete(tmp_path: Path) -> None:
    artifact = tmp_path / "timeout.zip"
    artifact.write_bytes(_zip_bytes({"src/slow.py": "x = 1\n"}))
    report = {
        "results": [],
        "errors": [{"code": 2, "type": "Timeout", "path": "/scratch/src/tree/src/slow.py"}],
    }
    fake_bin = _write_fake_opengrep(tmp_path, report=report)

    exit_code, payload = sast_wrapper.scan_archive(
        artifact,
        scratch_dir=tmp_path / "scratch",
        opengrep_bin=fake_bin,
        rules_dir=RULES_DIR,
    )

    assert exit_code == sast_wrapper.EXIT_OK
    assert payload["findings"] == []
    assert payload["findings_truncated"] is True
    assert payload["scan_errors"] == 1


def test_per_rule_and_per_repo_caps_are_deterministic(tmp_path: Path) -> None:
    artifact = tmp_path / "many.zip"
    artifact.write_bytes(_zip_bytes({"src/app.py": "x = 1\n" * 600}))
    results = []
    # 60 findings for 6 distinct rules = 360 raw -> 50/rule = 300 -> capped to 200 per repo.
    rules = [
        "python-sql-injection",
        "python-command-injection",
        "python-template-injection",
        "python-ssrf",
        "python-unsafe-deserialization",
        "python-weak-crypto",
    ]
    for r_idx, check_id in enumerate(rules):
        for line in range(1, 61):
            results.append(
                {
                    "check_id": check_id,
                    "path": "/scratch/src/tree/src/app.py",
                    "start": {"line": r_idx * 70 + line, "col": 1},
                    "end": {"line": r_idx * 70 + line, "col": 5},
                    "extra": {"message": "match", "lines": "x = 1"},
                }
            )
    # Also include an unmapped rule ID that must be ignored.
    results.append(
        {
            "check_id": "unmapped-external-rule",
            "path": "/scratch/src/tree/src/app.py",
            "start": {"line": 1, "col": 1},
            "end": {"line": 1, "col": 5},
            "extra": {"message": "ignore me", "lines": "x = 1"},
        }
    )
    fake_bin = _write_fake_opengrep(tmp_path, report={"results": results, "errors": []})

    exit_code, payload = sast_wrapper.scan_archive(
        artifact,
        scratch_dir=tmp_path / "scratch",
        opengrep_bin=fake_bin,
        rules_dir=RULES_DIR,
    )

    assert exit_code == sast_wrapper.EXIT_OK
    assert payload["findings_truncated"] is True
    assert len(payload["findings"]) == sast_wrapper.MAX_FINDINGS_PER_REPO
    assert len(payload["capped_rules"]) == len(rules)
    counts: dict[str, int] = {}
    for item in payload["findings"]:
        counts[item["rule"]] = counts.get(item["rule"], 0) + 1
    assert all(count <= sast_wrapper.MAX_FINDINGS_PER_RULE for count in counts.values())
    # Round-robin ensures every triggered rule is represented under the 200-finding repo cap.
    assert set(counts) == {sast_wrapper.OPENGREP_RULE_MAP[r][0] for r in rules}


def test_tool_failure_invalid_report_and_rejected_archive(tmp_path: Path) -> None:
    artifact = tmp_path / "ok.zip"
    artifact.write_bytes(_zip_bytes({"src/app.py": "x = 1\n"}))

    failing_bin = _write_fake_opengrep(tmp_path, exit_code=2)
    code, payload = sast_wrapper.scan_archive(
        artifact,
        scratch_dir=tmp_path / "scratch1",
        opengrep_bin=failing_bin,
        rules_dir=RULES_DIR,
    )
    assert (code, payload["status"], payload["reason"]) == (
        sast_wrapper.EXIT_ERROR,
        "error",
        "tool_failed",
    )

    bad_json_bin = _write_fake_opengrep(tmp_path, report="{not json")
    code, payload = sast_wrapper.scan_archive(
        artifact,
        scratch_dir=tmp_path / "scratch2",
        opengrep_bin=bad_json_bin,
        rules_dir=RULES_DIR,
    )
    assert (code, payload["status"], payload["reason"]) == (
        sast_wrapper.EXIT_ERROR,
        "error",
        "invalid_report",
    )

    slip = ROOT / "tests" / "fixtures" / "archives" / "zip-slip.zip"
    code, payload = sast_wrapper.scan_archive(
        slip,
        scratch_dir=tmp_path / "scratch3",
        opengrep_bin=failing_bin,
        rules_dir=RULES_DIR,
    )
    assert (code, payload["status"], payload["reason"]) == (
        sast_wrapper.EXIT_REJECTED,
        "rejected",
        "unsafe_path",
    )


def test_cli_runs_with_stdlib_only(tmp_path: Path) -> None:
    artifact = tmp_path / "clean.zip"
    artifact.write_bytes(_zip_bytes({"node_modules/a.js": "console.log(1);\n"}))
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]); "
        "from attacksurf.sandbox_tools import sast; "
        "status = sast.main(sys.argv[2:]); "
        "sys.exit(99 if {'flask', 'pydantic', 'attacksurf.domain'} & set(sys.modules) else status)"
    )
    proc = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            code,
            str(SRC),
            str(artifact),
            "--scratch",
            str(tmp_path / "scratch"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    parsed = json.loads(proc.stdout)
    assert parsed["status"] == "ok"
    assert parsed["findings"] == []


def test_redacts_prefixed_python_string_literals() -> None:
    text = (
        'password = r"raw_secret_value_123"\n'
        'api_key = b"bytes_secret_value_456"\n'
        'auth_token = rb"rb_secret_value_789"\n'
        'secret = f"fstring_secret_value_012"\n'
    )

    redacted = sast_wrapper.redact_snippet(text)

    for leaked in (
        "raw_secret_value_123",
        "bytes_secret_value_456",
        "rb_secret_value_789",
        "fstring_secret_value_012",
    ):
        assert leaked not in redacted

"""Tests for the stdlib-only config-scan wrapper (`sandbox_tools/config.py`, #95)."""

import json
import tarfile
from pathlib import Path

import pytest

from attacksurf.sandbox_tools import config as config_wrapper
from tests.archive_fixtures import make_tar, make_zip, member

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "code_config"
TRIVY_REPORTS = FIXTURES / "trivy_reports"


def _archive_from_dir(directory: Path) -> bytes:
    entries: list[tuple[str, bytes]] = []
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            rel = path.relative_to(directory).as_posix()
            entries.append((rel, path.read_bytes()))
    return make_zip(entries)


def _write_fake_trivy(
    tmp_path: Path,
    *,
    exit_code: int = 0,
    report_path_source: Path | None = None,
    report_payload: object | None = None,
    raw_report_text: str | None = None,
    record_invocation_to: Path | None = None,
) -> Path:
    script = tmp_path / "fake-trivy.py"
    lines = [
        "#!/usr/bin/env python3",
        "import json, os, shutil, sys",
        "args = sys.argv[1:]",
        "output_path = None",
        "for i, a in enumerate(args):",
        "    if a == '--output' and i + 1 < len(args):",
        "        output_path = args[i + 1]",
    ]
    if record_invocation_to is not None:
        lines.extend(
            [
                f"with open({str(record_invocation_to)!r}, 'w', encoding='utf-8') as f:",
                "    json.dump({'args': args, 'cwd': os.getcwd(), 'env': dict(os.environ)}, f)",
            ]
        )
    if report_path_source is not None:
        lines.extend(
            [
                "if output_path:",
                f"    shutil.copyfile({str(report_path_source)!r}, output_path)",
            ]
        )
    elif raw_report_text is not None:
        lines.extend(
            [
                "if output_path:",
                "    with open(output_path, 'w', encoding='utf-8') as f:",
                f"        f.write({raw_report_text!r})",
            ]
        )
    elif report_payload is not None:
        lines.extend(
            [
                "if output_path:",
                "    with open(output_path, 'w', encoding='utf-8') as f:",
                f"        json.dump({report_payload!r}, f)",
            ]
        )
    lines.append(f"sys.exit({exit_code})")
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    script.chmod(0o755)
    return script


@pytest.mark.parametrize(
    ("fixture_name", "expected_rule"),
    [
        ("iac_public_bucket", "code.iac.public_bucket"),
        ("iac_open_ingress", "code.iac.open_ingress"),
        ("iac_privileged_pod", "code.iac.privileged_pod"),
    ],
)
def test_recorded_trivy_fixtures_trigger_only_their_expected_iac_rule(
    tmp_path: Path, fixture_name: str, expected_rule: str
) -> None:
    artifact = tmp_path / "artifact"
    artifact.write_bytes(_archive_from_dir(FIXTURES / fixture_name))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    inv_file = tmp_path / "invocation.json"
    fake_trivy = _write_fake_trivy(
        tmp_path,
        report_path_source=TRIVY_REPORTS / f"{fixture_name}.json",
        record_invocation_to=inv_file,
    )

    code, payload = config_wrapper.scan_archive(artifact, scratch_dir=scratch, trivy_bin=fake_trivy)

    assert code == config_wrapper.EXIT_OK
    assert payload["status"] == "ok"
    assert payload["findings"]
    assert {f["rule"] for f in payload["findings"]} == {expected_rule}
    assert all(f["family"] == "iac" for f in payload["findings"])
    assert all(f["meta"]["trivy_ids"] for f in payload["findings"])

    inv = json.loads(inv_file.read_text(encoding="utf-8"))
    assert "--skip-check-update" in inv["args"]
    assert "--skip-version-check" in inv["args"]
    assert "--disable-telemetry" in inv["args"]
    assert inv["args"][inv["args"].index("--ignorefile") + 1] == ""
    assert inv["args"][inv["args"].index("--misconfig-scanners") + 1] == "terraform,kubernetes"
    assert not (scratch / "src").exists()
    assert not (scratch / "trivy.json").exists()


def test_clean_fixture_archive_stays_silent_across_all_three_families(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact"
    artifact.write_bytes(_archive_from_dir(FIXTURES / "clean"))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    fake_trivy = _write_fake_trivy(tmp_path, report_path_source=TRIVY_REPORTS / "clean.json")

    code, payload = config_wrapper.scan_archive(artifact, scratch_dir=scratch, trivy_bin=fake_trivy)

    assert code == config_wrapper.EXIT_OK
    assert payload["findings"] == []
    assert payload["findings_truncated"] is False
    assert payload["capped_rules"] == []


def test_skips_vendored_files_without_rejecting(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact"
    artifact.write_bytes(
        make_tar(
            [
                member("vendor/pkg/Dockerfile", b"FROM python:latest\n"),
                member("node_modules/lib/Dockerfile", b"FROM ubuntu\n"),
                member("docs/link", kind=tarfile.SYMTYPE, link="/etc/passwd"),
            ]
        )
    )
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    inv_file = tmp_path / "inv.json"
    fake_trivy = _write_fake_trivy(tmp_path, record_invocation_to=inv_file)

    code, payload = config_wrapper.scan_archive(artifact, scratch_dir=scratch, trivy_bin=fake_trivy)

    assert code == config_wrapper.EXIT_OK
    assert payload["findings"] == []
    assert payload["skipped_files"] == {
        "vendored": 2,
        "generated": 0,
        "minified": 0,
        "large": 0,
    }
    assert payload["extraction"]["skipped"] == 1
    assert not inv_file.exists()


def test_skipped_config_candidates_reject_incomplete_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config_wrapper, "MAX_CONFIG_FILE_BYTES", 4096)
    artifact = tmp_path / "artifact"
    artifact.write_bytes(
        make_tar(
            [
                member(
                    "deploy/Dockerfile.gen",
                    b"# Code generated by tool. DO NOT EDIT.\nFROM python:latest\n",
                ),
                member("deploy/minified.yaml", (b"a" * 2500) + b"\n"),
                member("deploy/oversized.tf", b'resource "aws_s3_bucket" "x" {}\n' * 200),
                member("Dockerfile", b"FROM ubuntu:24.04\n" + (b"# pad\n" * 3000)),
            ]
        )
    )
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    fake_trivy = _write_fake_trivy(tmp_path)

    code, payload = config_wrapper.scan_archive(artifact, scratch_dir=scratch, trivy_bin=fake_trivy)

    # Skipping a Dockerfile/IaC candidate must not complete as full coverage: the lifecycle
    # would otherwise mark prior findings fixed without rescanning those files.
    assert code == config_wrapper.EXIT_REJECTED
    assert payload == {"version": 2, "status": "rejected", "reason": "incomplete_coverage"}


def test_large_non_iac_json_and_lockfiles_do_not_reject_incomplete_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config_wrapper, "MAX_CONFIG_FILE_BYTES", 4096)
    artifact = tmp_path / "artifact"
    package_lock = b'{"name":"demo","lockfileVersion":3,"pad":"' + b"x" * 5000 + b'"}'
    artifact.write_bytes(
        make_zip(
            [
                ("package-lock.json", package_lock),
                ("pnpm-lock.yaml", b"lockfileVersion: '9.0'\n" + (b"# dep\n" * 1000)),
                ("data/catalog.json", b'{"items":[' + (b'"entry",' * 800) + b'"end"]}'),
                ("Dockerfile", b"FROM ubuntu:24.04\n"),
            ]
        )
    )
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    inv_file = tmp_path / "inv.json"
    fake_trivy = _write_fake_trivy(tmp_path, record_invocation_to=inv_file)

    code, payload = config_wrapper.scan_archive(artifact, scratch_dir=scratch, trivy_bin=fake_trivy)

    assert code == config_wrapper.EXIT_OK
    assert payload["status"] == "ok"
    assert [f["rule"] for f in payload["findings"]] == ["code.docker.root_user"]
    assert payload["skipped_files"]["large"] == 3
    assert not inv_file.exists()


@pytest.mark.parametrize(
    ("rel_path", "content"),
    [
        (
            "k8s/pod.json",
            b'{"apiVersion":"v1","kind":"Pod","metadata":{"name":"app","pad":"'
            + b"x" * 5000
            + b'"}}',
        ),
        (
            "infra/main.tf.json",
            b'{"resource":{"aws_s3_bucket":{"b":{"bucket":"' + b"x" * 5000 + b'"}}}}',
        ),
    ],
)
def test_skipped_json_iac_manifests_still_reject_incomplete_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rel_path: str, content: bytes
) -> None:
    monkeypatch.setattr(config_wrapper, "MAX_CONFIG_FILE_BYTES", 4096)
    artifact = tmp_path / "artifact"
    artifact.write_bytes(make_zip([(rel_path, content), ("Dockerfile", b"FROM ubuntu:24.04\n")]))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    fake_trivy = _write_fake_trivy(tmp_path)

    code, payload = config_wrapper.scan_archive(artifact, scratch_dir=scratch, trivy_bin=fake_trivy)

    assert code == config_wrapper.EXIT_REJECTED
    assert payload == {"version": 2, "status": "rejected", "reason": "incomplete_coverage"}


def test_caps_per_rule_and_per_repo_are_enforced_deterministically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config_wrapper, "MAX_FINDINGS_PER_RULE", 3)
    monkeypatch.setattr(config_wrapper, "MAX_FINDINGS_PER_REPO", 5)
    entries = [
        (f"svc{i:02d}/Dockerfile", b"FROM python:latest\nADD https://example.com/a /app/\n")
        for i in range(6)
    ]
    artifact = tmp_path / "artifact"
    artifact.write_bytes(make_zip(entries))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    fake_trivy = _write_fake_trivy(tmp_path)

    code, payload = config_wrapper.scan_archive(artifact, scratch_dir=scratch, trivy_bin=fake_trivy)

    # A capped result must not be reported as a completed scan: the lifecycle would treat it
    # as full coverage and auto-fix findings that merely fell outside the cap.
    assert code == config_wrapper.EXIT_REJECTED
    assert payload == {"version": 2, "status": "rejected", "reason": "too_many_findings"}


def test_workflow_under_a_single_repository_wrapper_is_detected(tmp_path: Path) -> None:
    workflow = (
        b"name: CI\non: push\npermissions:\n  contents: read\njobs:\n  lint:\n"
        b"    runs-on: ubuntu-latest\n    steps:\n      - uses: thirdparty/some-action@v1\n"
    )
    artifact = tmp_path / "artifact"
    artifact.write_bytes(make_zip([("demo-main/.github/workflows/ci.yml", workflow)]))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    inv_file = tmp_path / "inv.json"
    fake_trivy = _write_fake_trivy(tmp_path, record_invocation_to=inv_file)

    code, payload = config_wrapper.scan_archive(artifact, scratch_dir=scratch, trivy_bin=fake_trivy)

    assert code == config_wrapper.EXIT_OK
    assert [f["rule"] for f in payload["findings"]] == ["code.ci.unpinned_action"]
    # Evidence keeps the path as extracted, including the wrapper directory.
    assert payload["findings"][0]["path"] == "demo-main/.github/workflows/ci.yml"
    assert not inv_file.exists()


def test_errors_and_rejections_return_contract_payloads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    fake_ok = _write_fake_trivy(tmp_path)

    # Missing artifact -> io_error
    code, payload = config_wrapper.scan_archive(
        tmp_path / "missing", scratch_dir=scratch, trivy_bin=fake_ok
    )
    assert code == config_wrapper.EXIT_ERROR
    assert payload == {"version": 2, "status": "error", "reason": "io_error"}

    # Bad archive -> rejected unknown_format
    bad = tmp_path / "bad"
    bad.write_bytes(b"not an archive")
    code, payload = config_wrapper.scan_archive(bad, scratch_dir=scratch, trivy_bin=fake_ok)
    assert code == config_wrapper.EXIT_REJECTED
    assert payload == {"version": 2, "status": "rejected", "reason": "unknown_format"}

    # Non-zero trivy exit -> tool_failed
    tf_art = tmp_path / "tf.zip"
    tf_art.write_bytes(make_zip([("main.tf", b'resource "aws_s3_bucket" "b" {}\n')]))
    fake_fail = _write_fake_trivy(tmp_path, exit_code=2)
    code, payload = config_wrapper.scan_archive(tf_art, scratch_dir=scratch, trivy_bin=fake_fail)
    assert code == config_wrapper.EXIT_ERROR
    assert payload == {"version": 2, "status": "error", "reason": "tool_failed"}

    # Malformed trivy JSON -> invalid_report
    fake_bad_json = _write_fake_trivy(tmp_path, raw_report_text="{broken")
    code, payload = config_wrapper.scan_archive(
        tf_art, scratch_dir=scratch, trivy_bin=fake_bad_json
    )
    assert code == config_wrapper.EXIT_ERROR
    assert payload == {"version": 2, "status": "error", "reason": "invalid_report"}

    # Output over limit -> rejected output_too_large
    monkeypatch.setattr(config_wrapper, "MAX_OUTPUT_BYTES", 50)
    code, payload = config_wrapper.scan_archive(
        tf_art, scratch_dir=scratch, trivy_bin=_write_fake_trivy(tmp_path, report_payload={})
    )
    assert code == config_wrapper.EXIT_REJECTED
    assert payload == {"version": 2, "status": "rejected", "reason": "output_too_large"}


def test_cli_main_prints_one_json_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    artifact = tmp_path / "artifact"
    artifact.write_bytes(make_zip([("README.md", b"# clean\n")]))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    fake_trivy = _write_fake_trivy(tmp_path)

    rc = config_wrapper.main([str(artifact), "--scratch", str(scratch), "--trivy", str(fake_trivy)])

    assert rc == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["status"] == "ok"


def test_scan_archive_emits_bounded_repo_inventory(tmp_path: Path) -> None:
    artifact = tmp_path / "repo.zip"
    artifact.write_bytes(
        make_zip(
            [
                ("app.py", b"print('hi')\n"),
                ("worker.py", b"print('w')\n"),
                ("web/index.ts", b"export const x = 1;\n"),
                ("node_modules/pkg/index.js", b"ignored\n"),
                ("pyproject.toml", b"[project]\nname='app'\n"),
                (
                    "Dockerfile",
                    b'FROM python:3.12-slim\nEXPOSE 8000\nCMD ["gunicorn", "app:app"]\n',
                ),
                (
                    ".github/workflows/deploy.yml",
                    (
                        b"on: push\njobs:\n  deploy:\n    environment: staging\n"
                        b"    steps:\n      - uses: cloudflare/wrangler-action@v3\n"
                    ),
                ),
            ]
        )
    )
    scratch = tmp_path / "scratch"
    scratch.mkdir()

    code, payload = config_wrapper.scan_archive(
        artifact, scratch_dir=scratch, trivy_bin=_write_fake_trivy(tmp_path)
    )

    assert code == config_wrapper.EXIT_OK
    assert payload["version"] == 2
    inventory = payload["inventory"]
    assert inventory["languages"] == ["Python", "TypeScript"]
    assert inventory["manifests"] == [
        "pyproject.toml",
        "Dockerfile",
        ".github/workflows/deploy.yml",
    ]
    assert inventory["entrypoints"] == [
        {"path": "Dockerfile", "exposed_ports": ["8000"], "command": "gunicorn"}
    ]
    assert inventory["ci_deploy_targets"] == [
        {
            "path": ".github/workflows/deploy.yml",
            "job": "deploy",
            "actions": ["cloudflare/wrangler-action"],
            "environment": "staging",
        }
    ]

"""Tests for the stdlib-only secret-scan wrapper (`sandbox_tools/secrets.py`, ADR 0035)."""

import hashlib
import json
import tarfile
from pathlib import Path

import pytest

from attacksurf.sandbox_tools import secrets as secret_wrapper
from tests.archive_fixtures import make_tar, make_zip, member
from tests.git_pack_fixtures import single_commit_pack


def _write_fake_gitleaks(
    tmp_path: Path,
    *,
    exit_code: int = 0,
    report_payload: object | None = None,
    raw_report_text: str | None = None,
    record_invocation_to: Path | None = None,
) -> Path:
    script = tmp_path / "fake-gitleaks.py"
    lines = [
        "#!/usr/bin/env python3",
        "import json, os, sys",
        "args = sys.argv[1:]",
        "report_path = None",
        "for i, a in enumerate(args):",
        "    if a == '--report-path' and i + 1 < len(args):",
        "        report_path = args[i + 1]",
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
                "if report_path:",
                "    with open(report_path, 'w', encoding='utf-8') as f:",
                f"        f.write({raw_report_text!r})",
            ]
        )
    elif report_payload is not None:
        lines.extend(
            [
                "if report_path:",
                "    with open(report_path, 'w', encoding='utf-8') as f:",
                f"        json.dump({report_payload!r}, f)",
            ]
        )
    lines.append(f"sys.exit({exit_code})")
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    script.chmod(0o755)
    return script


@pytest.mark.parametrize(
    ("secret", "expected"),
    [
        ("short", "[redacted]"),
        ("1234567", "[redacted]"),
        ("12345678", "…78"),
        ("exact15charstkn", "…kn"),
        ("abcd12345678wxyz", "abcd…wxyz"),
        ("-----BEGIN " + "PRIVATE KEY-----123456", "[redacted]"),
        ("contains private key inline", "[redacted]"),
        ("ab…d12345678wx…z", "ab?d…wx?z"),
    ],
)
def test_redact_preview_matches_adr_0035_table(secret: str, expected: str) -> None:
    assert secret_wrapper.redact_preview(secret) == expected


def test_redact_path_replaces_secrets_longest_first_and_truncates() -> None:
    outer = "tok_" + "a" * 20
    inner = "tok_" + "a" * 8
    replacements = [
        (outer, "tok_…aaaa"),
        (inner, "…aaaa"),
    ]
    redacted = secret_wrapper.redact_path(f"dir/{outer}/file.py", replacements, 512)
    assert outer not in redacted
    assert inner not in redacted
    assert redacted == "dir/tok_…aaaa/file.py"

    long_path = "a/" * 300 + "end.py"
    truncated = secret_wrapper.redact_path(long_path, [], 256)
    assert len(truncated) == 256
    assert truncated.endswith("…")


def test_scan_archive_runs_gitleaks_with_fixed_flags_and_redacts_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_val = "FAKE" + "_" + "SECRET_TOKEN_9876"
    short_secret = "mini_9876"
    artifact = tmp_path / "artifact"
    artifact.write_bytes(
        make_tar(
            [
                member("src/app.py", b"key = 'placeholder'\n"),
                member(f"links/{secret_val}/sym", kind=tarfile.SYMTYPE, link="/etc/passwd"),
            ]
        )
    )
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    config = tmp_path / "gitleaks.toml"
    config.write_text("[extend]\nuseDefault = true\n")
    ignore = tmp_path / "gitleaksignore"
    ignore.write_text("")
    invocation_file = tmp_path / "invocation.json"

    fake_bin = _write_fake_gitleaks(
        tmp_path,
        report_payload=[
            {
                "RuleID": "generic-api-key",
                "File": f"tree/dir/{secret_val}/app.py",
                "StartLine": 0,
                "Secret": secret_val,
            },
            {
                "RuleID": "slack-access-token",
                "File": f"{scratch / 'src' / 'tree'}/other.py",
                "StartLine": 42,
                "Secret": short_secret,
            },
        ],
        record_invocation_to=invocation_file,
    )
    monkeypatch.setenv("GITLEAKS_CONFIG", "/evil/config.toml")

    code, payload = secret_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch,
        gitleaks_bin=fake_bin,
        config_path=config,
        ignore_path=ignore,
    )

    assert code == secret_wrapper.EXIT_OK
    assert payload["version"] == 2
    assert payload["suppressed"] == 0
    assert payload["status"] == "ok"
    assert payload["extraction"] == {
        "format": "tar",
        "files": 1,
        "total_bytes": len(b"key = 'placeholder'\n"),
        "skipped": 1,
        "skipped_sample": [{"path": "links/FAKE…9876/sym", "reason": "symlink"}],
    }
    assert payload["findings"] == [
        {
            "rule": "generic-api-key",
            "path": "dir/FAKE…9876/app.py",
            "line": 1,
            "preview": "FAKE…9876",
            "sha256": hashlib.sha256(secret_val.encode()).hexdigest(),
            "suppressed": False,
            "suppression_reason": None,
        },
        {
            "rule": "slack-access-token",
            "path": "other.py",
            "line": 42,
            "preview": "…76",
            "sha256": hashlib.sha256(short_secret.encode()).hexdigest(),
            "suppressed": False,
            "suppression_reason": None,
        },
    ]
    serialized = json.dumps(payload)
    assert secret_val not in serialized
    assert short_secret not in serialized

    inv = json.loads(invocation_file.read_text())
    assert inv["cwd"] == str(scratch)
    assert "GITLEAKS_CONFIG" not in inv["env"]
    assert "--ignore-gitleaks-allow" in inv["args"]
    assert inv["args"][inv["args"].index("--config") + 1] == str(config)
    assert inv["args"][inv["args"].index("--gitleaks-ignore-path") + 1] == str(ignore)
    assert not (scratch / "src").exists()
    assert not (scratch / "report.json").exists()


@pytest.mark.parametrize("prefix", ["", "abc1234:", "./"])
def test_scan_archive_retains_ignored_match_and_unignored_sibling(
    tmp_path: Path, prefix: str
) -> None:
    artifact = tmp_path / "artifact"
    artifact.write_bytes(
        make_zip([(".gitleaksignore", f"# reason\n{prefix}.env:generic-api-key:1\n".encode())])
    )
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    fake_bin = _write_fake_gitleaks(
        tmp_path,
        report_payload=[
            {
                "RuleID": "generic-api-key",
                "File": "tree/.env",
                "StartLine": 1,
                "Secret": "fake-one",
            },
            {
                "RuleID": "generic-api-key",
                "File": "tree/.env",
                "StartLine": 2,
                "Secret": "fake-two",
            },
        ],
    )
    code, payload = secret_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch,
        gitleaks_bin=fake_bin,
        config_path=tmp_path / "cfg",
        ignore_path=tmp_path / "ign",
    )
    assert code == secret_wrapper.EXIT_OK
    assert payload["suppressed"] == 1
    assert [(f["suppressed"], f["suppression_reason"]) for f in payload["findings"]] == [
        (True, "gitleaksignore"),
        (False, None),
    ]


@pytest.mark.parametrize(
    "contents",
    [b"x" * 65, b"a.py:generic-api-key:1\nb.py:generic-api-key:1\n"],
    ids=["bytes", "entries"],
)
def test_scan_archive_ignores_entire_over_limit_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, contents: bytes
) -> None:
    monkeypatch.setattr(secret_wrapper, "MAX_IGNORE_BYTES", 64)
    monkeypatch.setattr(secret_wrapper, "MAX_IGNORE_ENTRIES", 1)
    artifact = tmp_path / "artifact"
    artifact.write_bytes(make_zip([(".gitleaksignore", contents)]))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    fake_bin = _write_fake_gitleaks(
        tmp_path,
        report_payload=[
            {
                "RuleID": "generic-api-key",
                "File": "tree/a.py",
                "StartLine": 1,
                "Secret": "fake-one",
            },
        ],
    )
    code, payload = secret_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch,
        gitleaks_bin=fake_bin,
        config_path=tmp_path / "cfg",
        ignore_path=tmp_path / "ign",
    )
    assert code == secret_wrapper.EXIT_OK
    assert payload["ignore_file_ignored"] is True
    assert payload["suppressed"] == 0
    assert payload["findings"][0]["suppressed"] is False


@pytest.mark.parametrize("symlink", [False, True])
def test_read_ignore_entries_does_not_follow_symlinks_or_require_a_file(
    tmp_path: Path, symlink: bool
) -> None:
    if symlink:
        target = tmp_path / "outside"
        target.write_text("app.py:generic-api-key:1\n")
        (tmp_path / ".gitleaksignore").symlink_to(target)
    assert secret_wrapper.read_ignore_entries(tmp_path) == (frozenset(), False)


def test_read_ignore_entries_skips_malformed_line_numbers(tmp_path: Path) -> None:
    (tmp_path / ".gitleaksignore").write_text(
        "a.py:generic-api-key:²\nb.py:generic-api-key:" + "9" * 5000 + "\nc.py:generic-api-key:7\n"
    )
    assert secret_wrapper.read_ignore_entries(tmp_path) == (
        frozenset({"c.py:generic-api-key:7"}),
        False,
    )


def test_scan_archive_handles_missing_or_empty_report_as_clean(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact"
    artifact.write_bytes(make_zip([("README.md", b"hello\n")]))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    fake_bin = _write_fake_gitleaks(tmp_path, exit_code=0, report_payload=None)

    code, payload = secret_wrapper.scan_archive(
        artifact,
        scratch_dir=scratch,
        gitleaks_bin=fake_bin,
        config_path=tmp_path / "cfg",
        ignore_path=tmp_path / "ign",
    )

    assert code == secret_wrapper.EXIT_OK
    assert payload["findings"] == []
    assert payload["extraction"]["files"] == 1


def test_scan_archive_rejects_bad_archive(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact"
    artifact.write_bytes(b"not an archive")
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    fake_bin = _write_fake_gitleaks(tmp_path)

    code, payload = secret_wrapper.scan_archive(
        artifact, scratch_dir=scratch, gitleaks_bin=fake_bin
    )

    assert code == secret_wrapper.EXIT_REJECTED
    assert payload == {"version": 2, "status": "rejected", "reason": "unknown_format"}


def test_scan_archive_rejects_over_1000_findings(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact"
    artifact.write_bytes(make_zip([("a.py", b"x = 1\n")]))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    findings = [
        {
            "RuleID": "generic-api-key",
            "File": "tree/a.py",
            "StartLine": i + 1,
            "Secret": f"sec_{i:06d}_abcdef",
        }
        for i in range(secret_wrapper.MAX_FINDINGS + 1)
    ]
    fake_bin = _write_fake_gitleaks(tmp_path, report_payload=findings)

    code, payload = secret_wrapper.scan_archive(
        artifact, scratch_dir=scratch, gitleaks_bin=fake_bin
    )

    assert code == secret_wrapper.EXIT_REJECTED
    assert payload == {"version": 2, "status": "rejected", "reason": "too_many_findings"}


def test_scan_archive_rejects_output_over_1mib(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = tmp_path / "artifact"
    artifact.write_bytes(make_zip([("a.py", b"x = 1\n")]))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(secret_wrapper, "MAX_OUTPUT_BYTES", 200)
    fake_bin = _write_fake_gitleaks(
        tmp_path,
        report_payload=[
            {
                "RuleID": "generic-api-key",
                "File": "tree/" + ("path/" * 30) + "a.py",
                "StartLine": 1,
                "Secret": "secret_value_123456",
            }
        ],
    )

    code, payload = secret_wrapper.scan_archive(
        artifact, scratch_dir=scratch, gitleaks_bin=fake_bin
    )

    assert code == secret_wrapper.EXIT_REJECTED
    assert payload == {"version": 2, "status": "rejected", "reason": "output_too_large"}


def test_scan_archive_errors_on_nonzero_exit_and_malformed_report(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact"
    artifact.write_bytes(make_zip([("a.py", b"x = 1\n")]))
    scratch = tmp_path / "scratch"
    scratch.mkdir()

    bad_exit = _write_fake_gitleaks(tmp_path, exit_code=2)
    code, payload = secret_wrapper.scan_archive(
        artifact, scratch_dir=scratch, gitleaks_bin=bad_exit
    )
    assert code == secret_wrapper.EXIT_ERROR
    assert payload == {"version": 2, "status": "error", "reason": "tool_failed"}

    bad_json = _write_fake_gitleaks(tmp_path, raw_report_text="{not-json")
    code2, payload2 = secret_wrapper.scan_archive(
        artifact, scratch_dir=scratch, gitleaks_bin=bad_json
    )
    assert code2 == secret_wrapper.EXIT_ERROR
    assert payload2 == {"version": 2, "status": "error", "reason": "invalid_report"}

    bad_rule = _write_fake_gitleaks(
        tmp_path,
        report_payload=[
            {"RuleID": "BAD_RULE", "File": "tree/a.py", "StartLine": 1, "Secret": "abcdefgh"}
        ],
    )
    code3, payload3 = secret_wrapper.scan_archive(
        artifact, scratch_dir=scratch, gitleaks_bin=bad_rule
    )
    assert code3 == secret_wrapper.EXIT_ERROR
    assert payload3 == {"version": 2, "status": "error", "reason": "invalid_report"}


def test_scan_archive_errors_on_missing_artifact(tmp_path: Path) -> None:
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    fake_bin = _write_fake_gitleaks(tmp_path)

    code, payload = secret_wrapper.scan_archive(
        tmp_path / "missing", scratch_dir=scratch, gitleaks_bin=fake_bin
    )

    assert code == secret_wrapper.EXIT_ERROR
    assert payload == {"version": 2, "status": "error", "reason": "io_error"}


def test_cli_main_prints_one_json_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    artifact = tmp_path / "artifact"
    artifact.write_bytes(make_zip([("a.py", b"x = 1\n")]))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    fake_bin = _write_fake_gitleaks(tmp_path, report_payload=[])

    rc = secret_wrapper.main(
        [
            str(artifact),
            "--scratch",
            str(scratch),
            "--gitleaks",
            str(fake_bin),
            "--config",
            str(tmp_path / "cfg"),
            "--ignore-path",
            str(tmp_path / "ign"),
        ]
    )

    assert rc == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["status"] == "ok"


def test_git_history_and_tree_share_the_match_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = tmp_path / "artifact"
    artifact.write_bytes(single_commit_pack({"settings.py": b"sentinel"}))
    scratch = tmp_path / "scratch"
    monkeypatch.setattr(secret_wrapper, "MAX_FINDINGS", 1)
    monkeypatch.setattr(secret_wrapper, "_prepare_git_history", lambda root, _pack, _info: root)

    def write_report(*, report_path: Path, **_: object) -> None:
        report_path.write_text(
            json.dumps(
                [
                    {
                        "RuleID": "generic-api-key",
                        "File": "settings.py",
                        "StartLine": 1,
                        "Secret": "placeholder",
                        "Commit": "ab" * 20,
                    }
                ]
            )
        )

    monkeypatch.setattr(secret_wrapper, "_run_gitleaks", write_report)

    exit_code, payload = secret_wrapper.scan_archive(artifact, scratch_dir=scratch)

    assert exit_code == secret_wrapper.EXIT_REJECTED
    assert payload == {"version": 3, "status": "rejected", "reason": "too_many_findings"}

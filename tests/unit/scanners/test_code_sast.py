"""Unit tests for `code.sast` scanner plugin and contract parser (#94)."""

import json
import secrets
import time
from typing import Any
from uuid import UUID, uuid4

import pytest

from attacksurf.domain.assets import AssetType
from attacksurf.domain.findings import MAX_LOCATION_LENGTH, Confidence
from attacksurf.domain.net import ScannerRuntime
from attacksurf.domain.rules import RULES
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scanners import AssetRef, ScanContext, ScannerError
from attacksurf.domain.scope import HttpPermission, ScopePolicyError
from attacksurf.infra.scope_guard import ScopeGuard, UnverifiedOwnership
from attacksurf.scanners.code.sast import ANALYZER_NAME, CodeSast
from attacksurf.scanners.code.sast_output import (
    ALLOWED_SAST_RULES,
    MAX_FINDINGS_PER_REPO,
    MAX_FINDINGS_PER_RULE,
    parse_sast_output,
)
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

_AWS_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


class _StubSandbox:
    def __init__(self, result: SandboxResult) -> None:
        self.result = result
        self.calls: list[tuple[str, UUID]] = []

    def run(self, analyzer: str, artifact_id: UUID) -> SandboxResult:
        self.calls.append((analyzer, artifact_id))
        return self.result


def _ok_payload(
    findings: list[dict[str, Any]] | None = None,
    *,
    skipped_sample: list[dict[str, str]] | None = None,
    skipped_files: dict[str, int] | None = None,
    findings_truncated: bool = False,
    capped_rules: list[str] | None = None,
) -> bytes:
    return json.dumps(
        {
            "version": 1,
            "status": "ok",
            "engine": "opengrep",
            "engine_version": "2.0.0",
            "extraction": {
                "format": "zip",
                "files": 3,
                "total_bytes": 512,
                "skipped": len(skipped_sample or []),
                "skipped_sample": skipped_sample or [],
            },
            "skipped_files": skipped_files
            or {"vendored": 1, "minified": 1, "generated": 0, "large": 0},
            "findings": findings if findings is not None else [],
            "findings_truncated": findings_truncated,
            "capped_rules": capped_rules or [],
        }
    ).encode("utf-8")


def _sample_finding(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "rule": "code.sast.sql_injection",
        "engine_rule": "python-sql-injection",
        "language": "python",
        "path": "src/app.py",
        "start_line": 14,
        "end_line": 16,
        "confidence": "high",
        "message": "SQL query constructed with string formatting.",
        "snippet": 'cursor.execute(f"SELECT * FROM users WHERE id = {uid}")',
        "snippet_truncated": False,
    }
    base.update(overrides)
    return base


def test_every_allowed_sast_rule_exists_in_catalog() -> None:
    assert len(ALLOWED_SAST_RULES) == 9
    for rule_id in ALLOWED_SAST_RULES:
        assert rule_id in RULES


def test_code_sast_scanner_declares_networkless_analysis_grant() -> None:
    scanner = CodeSast()
    assert scanner.name == "code.sast"
    assert scanner.queue == "analysis"
    assert scanner.asset_types == frozenset({AssetType.REPO})
    assert scanner.requires_verification is False
    assert scanner.grant.http is HttpPermission.NONE
    assert scanner.grant.dns_lookups == 0
    assert scanner.grant.sandbox_analyzers == frozenset({ANALYZER_NAME})


def test_code_sast_fails_without_runtime_or_artifact() -> None:
    scanner = CodeSast()
    asset = AssetRef(type=AssetType.REPO, value="upload/demo.zip")
    ctx_no_runtime = ScanContext(uuid4(), uuid4(), asset, "code")
    with pytest.raises(ScannerError, match="guarded runtime"):
        scanner.run(ctx_no_runtime, asset)

    sandbox = _StubSandbox(SandboxResult(0, _ok_payload()))
    runtime = ScannerRuntime(
        dns=StubDns(),  # type: ignore[arg-type]
        http=StubHttp(),  # type: ignore[arg-type]
        sandbox=sandbox,
    )
    ctx_no_artifact = ScanContext(uuid4(), uuid4(), asset, "code", runtime=runtime)
    with pytest.raises(ScannerError, match="no artifact"):
        scanner.run(ctx_no_artifact, asset)


def test_code_sast_run_parses_findings_and_redacts_secrets_in_depth() -> None:
    raw_aws = "AKIA" + "".join(secrets.choice(_AWS_ALPHABET) for _ in range(16))
    raw_pass = "SuperSecretDbPass99!"
    payload = _ok_payload(
        [
            _sample_finding(
                snippet=(
                    f"cursor.execute(f\"SELECT * FROM t WHERE k = '{raw_aws}'\")\n"  # noqa: S608
                    f'url = "postgres://admin:{raw_pass}@db.local/app"'
                ),
                message=f"SQLi with {raw_aws}",
            ),
            _sample_finding(
                rule="code.sast.tls_verify_disabled",
                engine_rule="go-tls-verify-disabled",
                language="go",
                path="pkg/client.go",
                start_line=49,
                end_line=49,
                confidence="medium",
                message="TLS verification disabled.",
                snippet="return &tls.Config{InsecureSkipVerify: true}",
            ),
        ]
    )
    sandbox = _StubSandbox(SandboxResult(0, payload))
    asset = AssetRef(type=AssetType.REPO, value="upload/demo.zip")
    artifact_id = uuid4()
    runtime = ScannerRuntime(
        dns=StubDns(),  # type: ignore[arg-type]
        http=StubHttp(),  # type: ignore[arg-type]
        sandbox=sandbox,
    )
    ctx = ScanContext(uuid4(), uuid4(), asset, "code", runtime=runtime, artifact_id=artifact_id)

    output = CodeSast().run(ctx, asset)

    assert sandbox.calls == [(ANALYZER_NAME, artifact_id)]
    assert len(output.findings) == 2

    sqli, tls = output.findings
    assert sqli.rule_id == "code.sast.sql_injection"
    assert sqli.location == "src/app.py:14-16"
    assert sqli.confidence is Confidence.HIGH
    assert tls.rule_id == "code.sast.tls_verify_disabled"
    assert tls.location == "pkg/client.go:49"
    assert tls.confidence is Confidence.MEDIUM

    serialized = json.dumps(output.model_dump(mode="json"), ensure_ascii=False)
    assert raw_aws not in serialized
    assert raw_pass not in serialized
    assert f"{raw_aws[:4]}…{raw_aws[-4:]}" in str(sqli.evidence[0].data["snippet"])
    assert "postgres://[redacted]@db.local/app" in str(sqli.evidence[0].data["snippet"])

    details = output.observations[0].details["sast_scan"]
    assert isinstance(details, dict)
    assert details["engine"] == "opengrep"
    assert details["engine_version"] == "2.0.0"
    assert details["skipped_files"] == {"vendored": 1, "minified": 1, "generated": 0, "large": 0}


def test_parse_sast_output_redacts_quoted_dict_credentials_and_multiline_pem() -> None:
    bearer_secret = "opaque'bearer_secret_token_123"
    dict_pass = "Dict'Password\"Secret99!"
    go_pass = "opaque'private_password_123"
    go_multiline_1 = "go_raw_multiline_secret_part_1"
    go_multiline_2 = "go_raw_multiline_secret_part_2"
    pem_hdr = "-----BEGIN EC " + "PRIVATE KEY-----"
    pem_ftr = "-----END EC " + "PRIVATE KEY-----"
    pem_body = "MHcCAQEEIExamplePrivateKeyBodySecret999"
    payload = _ok_payload(
        [
            _sample_finding(
                rule="code.sast.tls_verify_disabled",
                engine_rule="python-tls-verify-disabled",
                snippet=(
                    'requests.get(url, headers={"Authorization": '
                    f'"Bearer {bearer_secret}"}}, json={{"password": "{dict_pass}"}}, verify=False)'
                ),
            ),
            _sample_finding(
                rule="code.sast.unsafe_deserialization",
                engine_rule="python-unsafe-deserialization",
                start_line=20,
                end_line=23,
                snippet=f'pickle.loads(b"""{pem_hdr}\n{pem_body}\n{pem_ftr}""")',
            ),
            _sample_finding(
                rule="code.sast.unsafe_deserialization",
                engine_rule="go-unsafe-deserialization",
                language="go",
                path="pkg/handler.go",
                start_line=2,
                end_line=7,
                snippet=(
                    "dec := gob.NewDecoder(r.Body)\n"
                    f'password := "{go_pass}"\n'
                    f"api_key := `{go_multiline_1}\n{go_multiline_2}`\n"
                    "dec.Decode(dst)"
                ),
            ),
        ]
    )
    asset = AssetRef(type=AssetType.REPO, value="upload/demo.zip")

    output = parse_sast_output(SandboxResult(0, payload), target=asset)
    serialized = json.dumps(output.model_dump(mode="json"), ensure_ascii=False)
    for raw in (
        bearer_secret,
        "bearer_secret",
        "Password",
        go_pass,
        "private_password",
        go_multiline_1,
        go_multiline_2,
        pem_body,
    ):
        assert raw not in serialized


def test_parse_sast_output_redacts_typed_declarations_and_triple_quoted_values() -> None:
    typed_secret = "aaaa-bbbb-cccc-dddd-eeeeeeee"
    triple_1 = "py_triple_quoted_secret_line_111"
    triple_2 = "py_triple_quoted_secret_line_222"
    payload = _ok_payload(
        [
            _sample_finding(
                rule="code.sast.unsafe_deserialization",
                engine_rule="go-unsafe-deserialization",
                language="go",
                path="pkg/handler.go",
                start_line=2,
                end_line=5,
                snippet=(
                    "dec := gob.NewDecoder(r.Body)\n"
                    f'var password string = "{typed_secret}"\n'
                    "dec.Decode(dst)"
                ),
            ),
            _sample_finding(
                rule="code.sast.tls_verify_disabled",
                engine_rule="python-tls-verify-disabled",
                start_line=10,
                end_line=14,
                snippet=(
                    'requests.post(url, data={"password": """\n'
                    + triple_1
                    + "\n"
                    + triple_2
                    + '\n"""}, verify=False)'
                ),
            ),
        ]
    )
    asset = AssetRef(type=AssetType.REPO, value="upload/demo.zip")

    output = parse_sast_output(SandboxResult(0, payload), target=asset)

    serialized = json.dumps(output.model_dump(mode="json"), ensure_ascii=False)
    for raw in (typed_secret, triple_1, triple_2):
        assert raw not in serialized
    snippets = [str(finding.evidence[0].data["snippet"]) for finding in output.findings]
    assert f'var password string = "{typed_secret[:4]}…{typed_secret[-4:]}"' in snippets[0]
    assert 'data={"password": """[redacted]"""}' in snippets[1]


def test_parse_sast_output_redacts_long_backslash_literal_quickly() -> None:
    snippet = 'password = """' + "\\" * 1900 + "\nsecret_tail_must_not_survive"
    payload = _ok_payload([_sample_finding(snippet=snippet)])
    asset = AssetRef(type=AssetType.REPO, value="upload/demo.zip")
    started = time.perf_counter()

    output = parse_sast_output(SandboxResult(0, payload), target=asset)

    elapsed = time.perf_counter() - started
    serialized = json.dumps(output.model_dump(mode="json"), ensure_ascii=False)
    assert "secret_tail_must_not_survive" not in serialized
    assert elapsed < 2.0


def test_parse_sast_output_marks_scan_errors_and_pruned_large_files_incomplete() -> None:
    raw = json.loads(_ok_payload([]))
    raw["scan_errors"] = 2
    asset = AssetRef(type=AssetType.REPO, value="upload/demo.zip")

    output = parse_sast_output(SandboxResult(0, json.dumps(raw).encode("utf-8")), target=asset)
    details = output.observations[0].details["sast_scan"]
    assert isinstance(details, dict)
    assert details["scan_errors"] == 2
    assert details["findings_truncated"] is True
    assert details["repo_capped"] is True

    raw_large = json.loads(_ok_payload([]))
    raw_large["skipped_files"]["large"] = 1
    out_large = parse_sast_output(
        SandboxResult(0, json.dumps(raw_large).encode("utf-8")), target=asset
    )
    details_large = out_large.observations[0].details["sast_scan"]
    assert isinstance(details_large, dict)
    assert details_large["findings_truncated"] is True
    assert details_large["repo_capped"] is True


def test_parse_sast_output_bounds_long_location_and_large_skipped_sample() -> None:
    long_path = "a/" * 280 + "vuln.py"
    sample = [{"path": f"dir/{'x' * 200}/{i}", "reason": "symlink"} for i in range(50)]
    payload = _ok_payload(
        [_sample_finding(path=long_path[:512], start_line=10, end_line=12)],
        skipped_sample=sample,
    )
    asset = AssetRef(type=AssetType.REPO, value="upload/demo.zip")

    output = parse_sast_output(SandboxResult(0, payload), target=asset)

    assert len(output.findings[0].location) <= MAX_LOCATION_LENGTH
    assert output.findings[0].location.endswith(":10-12")
    details = output.observations[0].details["sast_scan"]
    assert isinstance(details, dict)


def test_parse_sast_output_keeps_long_paths_sharing_prefix_distinct() -> None:
    prefix = "a/" * 250
    path_a = f"{prefix}file_a.py"
    path_b = f"{prefix}file_b.py"
    assert len(path_a) == 509
    assert len(path_b) == 509
    payload = _ok_payload(
        [
            _sample_finding(path=path_a, start_line=10, end_line=12),
            _sample_finding(path=path_b, start_line=10, end_line=12),
        ]
    )
    asset = AssetRef(type=AssetType.REPO, value="upload/demo.zip")

    output = parse_sast_output(SandboxResult(0, payload), target=asset)

    assert len(output.findings) == 2
    locations = [f.location for f in output.findings]
    assert len(set(locations)) == 2
    assert all(len(loc) <= MAX_LOCATION_LENGTH for loc in locations)
    assert all(loc.endswith(":10-12") for loc in locations)


@pytest.mark.parametrize(
    ("result", "match"),
    [
        (SandboxResult(None, b"", timed_out=True), "timed out"),
        (SandboxResult(None, b"", output_exceeded=True), "size limit"),
        (SandboxResult(0, b"{bad"), "invalid result"),
        (SandboxResult(0, b'{"status":"ok","status":"ok"}'), "invalid result"),
        (SandboxResult(1, _ok_payload()), "invalid result"),
        (
            SandboxResult(
                3,
                json.dumps({"version": 1, "status": "rejected", "reason": "unsafe_path"}).encode(),
            ),
            "unsafe_path",
        ),
        (
            SandboxResult(
                4,
                json.dumps({"version": 1, "status": "error", "reason": "tool_failed"}).encode(),
            ),
            "tool_failed",
        ),
        (
            SandboxResult(
                3,
                json.dumps({"version": 1, "status": "rejected", "reason": "bogus_reason"}).encode(),
            ),
            "invalid result",
        ),
    ],
)
def test_parse_sast_output_rejects_failure_and_malformed_results(
    result: SandboxResult, match: str
) -> None:
    asset = AssetRef(type=AssetType.REPO, value="upload/demo.zip")
    with pytest.raises(ScannerError, match=match):
        parse_sast_output(result, target=asset)


@pytest.mark.parametrize(
    "bad_finding",
    [
        _sample_finding(rule="code.sast.unknown_rule"),
        _sample_finding(language="cobol"),
        _sample_finding(start_line=20, end_line=10),
        _sample_finding(snippet="\n".join(f"line {i}" for i in range(11))),
        _sample_finding(extra_field="nope"),
    ],
)
def test_parse_sast_output_rejects_invalid_finding_fields(bad_finding: dict[str, Any]) -> None:
    asset = AssetRef(type=AssetType.REPO, value="upload/demo.zip")
    with pytest.raises(ScannerError, match="invalid result"):
        parse_sast_output(SandboxResult(0, _ok_payload([bad_finding])), target=asset)


def test_parse_sast_output_rejects_over_cap_payloads() -> None:
    asset = AssetRef(type=AssetType.REPO, value="upload/demo.zip")
    over_rule = [
        _sample_finding(start_line=i, end_line=i) for i in range(1, MAX_FINDINGS_PER_RULE + 2)
    ]
    with pytest.raises(ScannerError, match="invalid result"):
        parse_sast_output(SandboxResult(0, _ok_payload(over_rule)), target=asset)

    rules = sorted(ALLOWED_SAST_RULES)
    over_repo = [
        _sample_finding(rule=rules[i % len(rules)], start_line=i + 1, end_line=i + 1)
        for i in range(MAX_FINDINGS_PER_REPO + 1)
    ]
    with pytest.raises(ScannerError, match="invalid result"):
        parse_sast_output(SandboxResult(0, _ok_payload(over_repo)), target=asset)


def test_scope_guard_admits_code_sast_for_repo_and_blocks_domain() -> None:
    sandbox = _StubSandbox(SandboxResult(0, _ok_payload()))
    guard = ScopeGuard(
        dns=StubDns(),  # type: ignore[arg-type]
        http=StubHttp(),  # type: ignore[arg-type]
        ownership=UnverifiedOwnership(),
        sandbox=sandbox,
    )
    scanner = CodeSast()
    repo = AssetRef(type=AssetType.REPO, value="upload/demo.zip")
    ctx = ScanContext(uuid4(), uuid4(), repo, "code")
    runtime = guard.check(ctx, repo, scanner)
    runtime.close()

    domain = AssetRef(type=AssetType.DOMAIN, value="example.com")
    with pytest.raises(ScopePolicyError):
        guard.check(ScanContext(uuid4(), uuid4(), domain, "code"), domain, scanner)


def test_parse_sast_output_redacts_prefixed_python_literals() -> None:
    snippet = (
        'password = r"raw_secret_value_123"\n'
        'api_key = b"bytes_secret_value_456"\n'
        'auth_token = rb"rb_secret_value_789"\n'
    )
    payload = _ok_payload([_sample_finding(snippet=snippet)])
    asset = AssetRef(type=AssetType.REPO, value="upload/demo.zip")

    output = parse_sast_output(SandboxResult(0, payload), target=asset)

    serialized = json.dumps(output.model_dump(mode="json"), ensure_ascii=False)
    for leaked in ("raw_secret_value_123", "bytes_secret_value_456", "rb_secret_value_789"):
        assert leaked not in serialized

"""Unit tests for `code.secrets` rules, contract-v1 parser, and scanner plugin (#212)."""

import hashlib
import json
from uuid import uuid4

import pytest

from attacksurf.domain.assets import AssetType
from attacksurf.domain.findings import Confidence
from attacksurf.domain.net import ScannerRuntime
from attacksurf.domain.rules import RULES
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scanners import AssetRef, ScanContext, ScannerError
from attacksurf.domain.secrets import UnconfiguredSecretHasher
from attacksurf.infra.crypto import HmacSecretHasher
from attacksurf.scanners.code import secrets_output
from attacksurf.scanners.code.secrets import CodeSecrets
from attacksurf.scanners.code.secrets_output import (
    MAX_OCCURRENCES,
    is_test_path,
    map_gitleaks_rule,
    parse_secrets_output,
)
from tests.scanner_fixtures import FakeSandboxRunner
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

TARGET = AssetRef(type=AssetType.REPO, value="upload/app.zip")
SHA_A = hashlib.sha256(b"fake-aws-key-material").hexdigest()
SHA_B = hashlib.sha256(b"other-secret-material").hexdigest()


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("test/config.py", True),
        ("src/tests/app.py", True),
        ("pkg/__tests__/keys.ts", True),
        ("spec/auth.rb", True),
        ("specs/data.json", True),
        ("fixture/creds.env", True),
        ("tests/fixtures/secret.py", True),
        ("testdata/key.txt", True),
        ("src/test_data/token.go", True),
        ("mocks/client.js", True),
        ("src/__mocks__/api.ts", True),
        ("src/test_auth.py", True),
        ("pkg/auth_test.go", True),
        ("web/auth.test.ts", True),
        ("web/auth.spec.js", True),
        ("src/config/prod.py", False),
        ("app/contest/settings.py", False),
        ("src/attestation.py", False),
    ],
)
def test_is_test_path_classifies_test_and_prod_paths(path: str, expected: bool) -> None:
    assert is_test_path(path) is expected


@pytest.mark.parametrize(
    ("gitleaks_rule", "catalog_rule"),
    [
        ("aws-access-token", "code.secrets.aws_access_key"),
        ("github-pat", "code.secrets.github_token"),
        ("gitlab-pat", "code.secrets.gitlab_token"),
        ("private-key", "code.secrets.private_key"),
        ("slack-webhook-url", "code.secrets.slack_webhook"),
        ("slack-bot-token", "code.secrets.slack_token"),
        ("stripe-access-token", "code.secrets.stripe_key"),
        ("gcp-api-key", "code.secrets.google_api_key"),
        ("generic-api-key", "code.secrets.generic_api_key"),
        ("some-future-detector", "code.secrets.other"),
    ],
)
def test_map_gitleaks_rule_covers_catalog_and_fallback(
    gitleaks_rule: str, catalog_rule: str
) -> None:
    assert catalog_rule in RULES
    assert map_gitleaks_rule(gitleaks_rule) == catalog_rule


def _ok_result(
    findings: list[dict[str, object]],
    *,
    skipped: int = 0,
    skipped_sample: list[dict[str, str]] | None = None,
    suppressed: int = 0,
) -> SandboxResult:
    payload = {
        "version": 2,
        "suppressed": suppressed,
        "status": "ok",
        "extraction": {
            "format": "zip",
            "files": 5,
            "total_bytes": 1024,
            "skipped": skipped,
            "skipped_sample": skipped_sample or [],
        },
        "findings": [
            {"suppressed": False, "suppression_reason": None, **item} for item in findings
        ],
    }
    return SandboxResult(exit_code=0, stdout=json.dumps(payload).encode("utf-8"))


def test_parse_reference_output_caps_internal_host_evidence_and_ignores_source_only() -> None:
    payload = json.loads(_ok_result([]).stdout)
    payload["references"] = [
        *({"host": f"db-{i:02d}.internal", "in_config": True} for i in range(25)),
        {"host": "192.168.2.3"},
        {"host": "127.0.0.1", "in_config": True, "scheme": "http"},
        {"host": "203.0.113.1", "in_config": True},
        {"host": "::ffff:100.64.0.1", "in_config": True},
        {"host": "db-01.internal", "in_config": True, "scheme": "https"},
    ]

    output = parse_secrets_output(
        SandboxResult(0, json.dumps(payload).encode()),
        org_id=uuid4(),
        target=TARGET,
        secret_hasher=HmacSecretHasher(b"k" * 32),
    )

    [finding] = output.findings
    assert finding.rule_id == "code.references.internal_host"
    assert finding.evidence[0].data == {
        "hosts": ["127.0.0.1", "::ffff:100.64.0.1", *(f"db-{i:02d}.internal" for i in range(18))],
        "truncated": True,
    }


@pytest.mark.parametrize(
    "reference",
    [
        {"host": "https://api.example.com/path"},
        {"host": "user@api.example.com"},
        {"host": "api.example.com", "port": 443},
        {"host": "a.com", "in_config": "true"},
    ],
)
def test_parse_reference_output_rejects_malformed_candidates(reference: dict[str, object]) -> None:
    payload = json.loads(_ok_result([]).stdout)
    payload["references"] = [reference]
    with pytest.raises(ScannerError, match="invalid result"):
        parse_secrets_output(
            SandboxResult(0, json.dumps(payload).encode()),
            org_id=uuid4(),
            target=TARGET,
            secret_hasher=HmacSecretHasher(b"k" * 32),
        )


def test_parse_secrets_output_groups_occurrences_keys_hash_and_caps_at_20() -> None:
    org_id = uuid4()
    hasher = HmacSecretHasher(b"k" * 32)
    expected_keyed = hasher.key_hash(org_id, SHA_A)
    items: list[dict[str, object]] = [
        {
            "rule": "aws-access-token",
            "path": f"tests/file_{i:02d}.py",
            "line": i + 1,
            "preview": "AKIA…WXYZ",
            "sha256": SHA_A,
        }
        for i in range(MAX_OCCURRENCES + 3)
    ]
    # Add one non-test path occurrence after index 20 alphabetically so test_only must be False.
    items.append(
        {
            "rule": "aws-access-token",
            "path": "zzz_prod/app.py",
            "line": 7,
            "preview": "AKIA…WXYZ",
            "sha256": SHA_A,
        }
    )
    items.append(
        {
            "rule": "unmapped-rule",
            "path": "tests/other.py",
            "line": 3,
            "preview": "[redacted]",
            "sha256": SHA_B,
        }
    )

    output = parse_secrets_output(
        _ok_result(items, skipped=1, skipped_sample=[{"path": "link", "reason": "symlink"}]),
        org_id=org_id,
        target=TARGET,
        secret_hasher=hasher,
    )

    assert len(output.findings) == 2
    by_rule = {f.rule_id: f for f in output.findings}
    aws = by_rule["code.secrets.aws_access_key"]
    assert aws.location == f"secret:{expected_keyed}"
    assert aws.confidence is Confidence.HIGH
    ev = aws.evidence[0].data
    assert ev["secret_hash"] == expected_keyed
    assert ev["preview"] == "AKIA…WXYZ"
    assert ev["gitleaks_rule"] == "aws-access-token"
    assert len(ev["occurrences"]) == MAX_OCCURRENCES  # type: ignore[arg-type]
    assert ev["occurrences_truncated"] is True
    assert ev["test_only"] is False
    assert SHA_A not in json.dumps(ev)

    other = by_rule["code.secrets.other"]
    assert other.remediation_context == {"gitleaks_rule": "unmapped-rule"}
    assert other.evidence[0].data["test_only"] is True

    obs = output.observations[0]
    assert obs.details["secrets_scan"] == {
        "format": "zip",
        "files": 5,
        "total_bytes": 1024,
        "skipped": 1,
        "skipped_sample": [{"path": "link", "reason": "symlink"}],
        "suppressed": 0,
    }


@pytest.mark.parametrize("reverse", [False, True])
def test_parse_secrets_output_never_suppresses_group_with_an_unignored_match(reverse: bool) -> None:
    # Different detector rules may map to the same catalog rule and source location.
    base = {"path": "app.py", "line": 1, "preview": "[redacted]"}
    ignored = {
        **base,
        "rule": "first-unknown",
        "sha256": SHA_A,
        "suppressed": True,
        "suppression_reason": "gitleaksignore",
    }
    live = {
        **base,
        "rule": "second-unknown",
        "sha256": SHA_A,
        "suppressed": False,
        "suppression_reason": None,
    }
    separate = {**ignored, "sha256": SHA_B}
    items = [ignored, live, separate]
    if reverse:
        items.reverse()
    org_id, hasher = uuid4(), HmacSecretHasher(b"k" * 32)
    output = parse_secrets_output(
        _ok_result(items, suppressed=2),
        org_id=org_id,
        target=TARGET,
        secret_hasher=hasher,
    )
    by_location = {f.location: f for f in output.findings}
    assert by_location[f"secret:{hasher.key_hash(org_id, SHA_A)}"].suppressed is False
    sibling = by_location[f"secret:{hasher.key_hash(org_id, SHA_B)}"]
    assert sibling.suppressed is True
    assert sibling.suppression_reason == "gitleaksignore"
    details = output.observations[0].details["secrets_scan"]
    assert isinstance(details, dict)
    assert details["suppressed"] == 2


@pytest.mark.parametrize(
    ("flag", "reason", "count"),
    [(True, None, 1), (False, "gitleaksignore", 0), (True, "gitleaksignore", 0)],
)
def test_parse_secrets_output_rejects_inconsistent_suppression(
    flag: bool, reason: str | None, count: int
) -> None:
    result = _ok_result(
        [
            {
                "rule": "generic-api-key",
                "path": "a.py",
                "line": 1,
                "preview": "[redacted]",
                "sha256": SHA_A,
                "suppressed": flag,
                "suppression_reason": reason,
            }
        ],
        suppressed=count,
    )
    with pytest.raises(ScannerError, match="invalid result"):
        parse_secrets_output(
            result,
            org_id=uuid4(),
            target=TARGET,
            secret_hasher=HmacSecretHasher(b"k" * 32),
        )


def test_parse_secrets_output_trims_oversized_skipped_sample_to_16kib(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hasher = HmacSecretHasher(b"k" * 32)
    sample = [{"path": ("a" * 200), "reason": "symlink"} for _ in range(10)]
    monkeypatch.setattr(secrets_output, "MAX_ASSET_DETAILS_BYTES", 800)

    output = parse_secrets_output(
        _ok_result([], skipped=10, skipped_sample=sample),
        org_id=uuid4(),
        target=TARGET,
        secret_hasher=hasher,
    )

    details = output.observations[0].details["secrets_scan"]
    assert isinstance(details, dict)
    assert details["skipped"] == 10
    assert details["skipped_sample_truncated"] is True
    assert len(details["skipped_sample"]) < 10  # type: ignore[arg-type]
    encoded = json.dumps(output.observations[0].details).encode("utf-8")
    assert len(encoded) <= 800


@pytest.mark.parametrize(
    "bad_preview",
    ["AKIAIOSFODNN7EXAMPLE", "raw-secret", "ab…cd", "…123", "abcd…efg", ""],
)
def test_parse_secrets_output_rejects_unredacted_or_malformed_previews(bad_preview: str) -> None:
    res = _ok_result(
        [
            {
                "rule": "aws-access-token",
                "path": "app.py",
                "line": 1,
                "preview": bad_preview,
                "sha256": SHA_A,
            }
        ]
    )
    with pytest.raises(ScannerError, match="invalid result"):
        parse_secrets_output(
            res, org_id=uuid4(), target=TARGET, secret_hasher=HmacSecretHasher(b"k" * 32)
        )


@pytest.mark.parametrize(
    ("result", "expected_msg"),
    [
        (SandboxResult(exit_code=None, stdout=b"", timed_out=True), "timed out"),
        (SandboxResult(exit_code=None, stdout=b"", output_exceeded=True), "size limit"),
        (SandboxResult(exit_code=0, stdout=b"{bad"), "invalid result"),
        (
            SandboxResult(
                exit_code=3,
                stdout=json.dumps(
                    {"version": 2, "status": "rejected", "reason": "too_many_findings"}
                ).encode(),
            ),
            "too_many_findings",
        ),
        (
            SandboxResult(
                exit_code=4,
                stdout=json.dumps(
                    {"version": 2, "status": "error", "reason": "tool_failed"}
                ).encode(),
            ),
            "tool_failed",
        ),
        (
            SandboxResult(
                exit_code=0,
                stdout=json.dumps(
                    {"version": 2, "status": "rejected", "reason": "too_many_findings"}
                ).encode(),
            ),
            "invalid result",
        ),
    ],
)
def test_parse_secrets_output_rejects_failures_and_mismatched_exit_codes(
    result: SandboxResult, expected_msg: str
) -> None:
    with pytest.raises(ScannerError, match=expected_msg):
        parse_secrets_output(
            result, org_id=uuid4(), target=TARGET, secret_hasher=HmacSecretHasher(b"k" * 32)
        )


def test_parse_secrets_output_fails_when_secret_hasher_unconfigured() -> None:
    res = _ok_result(
        [
            {
                "rule": "aws-access-token",
                "path": "app.py",
                "line": 1,
                "preview": "AKIA…WXYZ",
                "sha256": SHA_A,
            }
        ]
    )
    with pytest.raises(ScannerError, match="not configured"):
        parse_secrets_output(
            res, org_id=uuid4(), target=TARGET, secret_hasher=UnconfiguredSecretHasher()
        )


def test_code_secrets_scanner_runs_gitleaks_analyzer() -> None:
    artifact_id = uuid4()
    sandbox = FakeSandboxRunner(_ok_result([]))
    runtime = ScannerRuntime(
        dns=StubDns(),  # type: ignore[arg-type]
        http=StubHttp(),  # type: ignore[arg-type]
        sandbox=sandbox,
        secret_hasher=HmacSecretHasher(b"k" * 32),
    )
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=TARGET,
        profile="code",
        runtime=runtime,
        artifact_id=artifact_id,
    )

    output = CodeSecrets().run(ctx, TARGET)

    assert sandbox.calls == [("gitleaks", artifact_id)]
    assert output.findings == ()
    details = output.observations[0].details["secrets_scan"]
    assert isinstance(details, dict)
    assert details["format"] == "zip"


def test_code_secrets_scanner_requires_runtime_and_artifact() -> None:
    scanner = CodeSecrets()
    ctx_no_rt = ScanContext(org_id=uuid4(), scan_id=uuid4(), root_asset=TARGET, profile="code")
    with pytest.raises(ScannerError, match="guarded runtime"):
        scanner.run(ctx_no_rt, TARGET)

    ctx_no_art = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=TARGET,
        profile="code",
        runtime=ScannerRuntime(dns=StubDns(), http=StubHttp()),  # type: ignore[arg-type]
    )
    with pytest.raises(ScannerError, match="no artifact"):
        scanner.run(ctx_no_art, TARGET)


def test_fetched_secret_report_must_identify_the_authorized_commit() -> None:
    result = _ok_result([])
    payload = json.loads(result.stdout)
    payload.update(version=3, head_commit="ab" * 20)
    payload["extraction"]["format"] = "git_pack"
    with pytest.raises(ScannerError, match="authorized revision"):
        parse_secrets_output(
            SandboxResult(0, json.dumps(payload).encode()),
            org_id=uuid4(),
            target=TARGET,
            secret_hasher=HmacSecretHasher(b"k" * 32),
            expected_commit="cd" * 20,
        )

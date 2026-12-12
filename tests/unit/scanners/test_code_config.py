"""Unit tests for `code.config` rules, contract parser, and scanner plugin (#95)."""

import json
from uuid import uuid4

import pytest

from attacksurf.domain.assets import AssetType
from attacksurf.domain.findings import MAX_LOCATION_LENGTH, Confidence
from attacksurf.domain.net import ScannerRuntime
from attacksurf.domain.rules import RULES
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scanners import AssetRef, ScanContext, ScannerError
from attacksurf.scanners.code import config_output
from attacksurf.scanners.code.config import CodeConfig
from attacksurf.scanners.code.config_output import (
    ALLOWED_CONFIG_RULES,
    MAX_FINDINGS_PER_RULE,
    parse_config_output,
)
from tests.scanner_fixtures import FakeSandboxRunner
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

TARGET = AssetRef(type=AssetType.REPO, value="upload/app.zip")


def _ok_result(
    findings: list[dict[str, object]],
    *,
    skipped: int = 0,
    skipped_sample: list[dict[str, str]] | None = None,
    skipped_files: dict[str, int] | None = None,
    findings_truncated: bool = False,
    capped_rules: list[str] | None = None,
) -> SandboxResult:
    payload = {
        "version": 1,
        "status": "ok",
        "extraction": {
            "format": "zip",
            "files": 4,
            "total_bytes": 512,
            "skipped": skipped,
            "skipped_sample": skipped_sample or [],
        },
        "findings": findings,
        "skipped_files": skipped_files
        or {"vendored": 0, "generated": 0, "minified": 0, "large": 0},
        "findings_truncated": findings_truncated,
        "capped_rules": capped_rules or [],
    }
    return SandboxResult(exit_code=0, stdout=json.dumps(payload).encode("utf-8"))


def test_every_allowed_config_rule_exists_in_rule_catalog() -> None:
    assert len(ALLOWED_CONFIG_RULES) == 11
    for rule_id in ALLOWED_CONFIG_RULES:
        assert rule_id in RULES


def test_parse_config_output_normalizes_all_three_families_and_locations() -> None:
    items: list[dict[str, object]] = [
        {
            "rule": "code.ci.unpinned_action",
            "family": "ci",
            "path": ".github/workflows/ci.yml",
            "line": 12,
            "detail": "Third-party action 'thirdparty/lint@v1' is not pinned.",
            "meta": {"job": "lint", "action": "thirdparty/lint@v1"},
        },
        {
            "rule": "code.docker.secret_in_env",
            "family": "docker",
            "path": "Dockerfile",
            "line": 4,
            "detail": "ENV sets a hardcoded secret for DB_PASSWORD.",
            "meta": {"instruction": "ENV", "variable": "DB_PASSWORD"},
        },
        {
            "rule": "code.iac.public_bucket",
            "family": "iac",
            "path": "infra/main.tf",
            "line": 1,
            "detail": "S3 bucket allows public access.",
            "meta": {
                "trivy_ids": ["AWS-0086", "AWS-0092"],
                "target_type": "terraform",
                "resource": "aws_s3_bucket.public",
            },
        },
    ]

    output = parse_config_output(
        _ok_result(items, skipped_files={"vendored": 2, "generated": 1, "minified": 0, "large": 0}),
        target=TARGET,
    )

    assert len(output.findings) == 3
    by_rule = {f.rule_id: f for f in output.findings}
    assert by_rule["code.ci.unpinned_action"].location == ".github/workflows/ci.yml:12"
    assert by_rule["code.docker.secret_in_env"].location == "Dockerfile:4:DB_PASSWORD"
    assert by_rule["code.iac.public_bucket"].location == "infra/main.tf:aws_s3_bucket.public"
    for finding in output.findings:
        assert finding.confidence is Confidence.HIGH
        assert finding.remediation_context == {"target": TARGET.value}

    details = output.observations[0].details["config_scan"]
    assert isinstance(details, dict)
    assert details["skipped_files"] == {"vendored": 2, "generated": 1, "minified": 0, "large": 0}


def test_parse_config_output_bounds_long_locations_and_oversized_skipped_sample(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    long_path = "a/" * 250 + "Dockerfile"
    res = _ok_result(
        [
            {
                "rule": "code.docker.root_user",
                "family": "docker",
                "path": long_path[:512],
                "line": 1,
                "detail": "No USER.",
                "meta": {"instruction": "USER", "user": "root"},
            }
        ],
        skipped=10,
        skipped_sample=[{"path": "x" * 200, "reason": "symlink"} for _ in range(10)],
    )
    monkeypatch.setattr(config_output, "MAX_ASSET_DETAILS_BYTES", 800)

    output = parse_config_output(res, target=TARGET)

    assert len(output.findings[0].location) <= MAX_LOCATION_LENGTH
    details = output.observations[0].details["config_scan"]
    assert isinstance(details, dict)
    assert details["skipped_sample_truncated"] is True
    assert len(json.dumps(output.observations[0].details).encode("utf-8")) <= 800


@pytest.mark.parametrize(
    ("bad_findings", "expected_msg"),
    [
        (
            [
                {
                    "rule": "code.secrets.aws_access_key",
                    "family": "ci",
                    "path": "a",
                    "line": 1,
                    "detail": "bad",
                }
            ],
            "invalid result",
        ),
        (
            [
                {
                    "rule": "code.docker.root_user",
                    "family": "ci",
                    "path": "Dockerfile",
                    "line": 1,
                    "detail": "mismatched family",
                }
            ],
            "invalid result",
        ),
        (
            [
                {
                    "rule": "code.docker.latest_tag",
                    "family": "docker",
                    "path": f"dir{i}/Dockerfile",
                    "line": 1,
                    "detail": "latest",
                }
                for i in range(MAX_FINDINGS_PER_RULE + 1)
            ],
            "invalid result",
        ),
    ],
)
def test_parse_config_output_rejects_invalid_rules_families_and_uncapped_lists(
    bad_findings: list[dict[str, object]], expected_msg: str
) -> None:
    with pytest.raises(ScannerError, match=expected_msg):
        parse_config_output(_ok_result(bad_findings), target=TARGET)


@pytest.mark.parametrize(
    ("result", "expected_msg"),
    [
        (SandboxResult(exit_code=None, stdout=b"", timed_out=True), "timed out"),
        (SandboxResult(exit_code=None, stdout=b"", output_exceeded=True), "size limit"),
        (SandboxResult(exit_code=0, stdout=b"{bad"), "invalid result"),
        (
            SandboxResult(
                exit_code=0,
                stdout=b'{"version":1,"version":1,"status":"ok"}',
            ),
            "invalid result",
        ),
        (
            SandboxResult(
                exit_code=3,
                stdout=json.dumps(
                    {"version": 1, "status": "rejected", "reason": "unknown_format"}
                ).encode(),
            ),
            "unknown_format",
        ),
        (
            SandboxResult(
                exit_code=3,
                stdout=json.dumps(
                    {"version": 1, "status": "rejected", "reason": "too_many_findings"}
                ).encode(),
            ),
            "too_many_findings",
        ),
        (
            SandboxResult(
                exit_code=3,
                stdout=json.dumps(
                    {"version": 1, "status": "rejected", "reason": "incomplete_coverage"}
                ).encode(),
            ),
            "incomplete_coverage",
        ),
        (
            SandboxResult(
                exit_code=4,
                stdout=json.dumps(
                    {"version": 1, "status": "error", "reason": "tool_failed"}
                ).encode(),
            ),
            "tool_failed",
        ),
        (
            SandboxResult(
                exit_code=0,
                stdout=json.dumps(
                    {"version": 1, "status": "error", "reason": "tool_failed"}
                ).encode(),
            ),
            "invalid result",
        ),
    ],
)
def test_parse_config_output_rejects_failures_and_mismatched_exit_codes(
    result: SandboxResult, expected_msg: str
) -> None:
    with pytest.raises(ScannerError, match=expected_msg):
        parse_config_output(result, target=TARGET)


def test_code_config_scanner_runs_trivy_analyzer_and_requires_runtime_and_artifact() -> None:
    artifact_id = uuid4()
    sandbox = FakeSandboxRunner(_ok_result([]))
    runtime = ScannerRuntime(
        dns=StubDns(),  # type: ignore[arg-type]
        http=StubHttp(),  # type: ignore[arg-type]
        sandbox=sandbox,
    )
    ctx = ScanContext(
        org_id=uuid4(),
        scan_id=uuid4(),
        root_asset=TARGET,
        profile="code",
        runtime=runtime,
        artifact_id=artifact_id,
    )

    output = CodeConfig().run(ctx, TARGET)

    assert sandbox.calls == [("trivy", artifact_id)]
    assert output.findings == ()

    with pytest.raises(ScannerError, match="guarded runtime"):
        CodeConfig().run(
            ScanContext(org_id=uuid4(), scan_id=uuid4(), root_asset=TARGET, profile="code"),
            TARGET,
        )
    with pytest.raises(ScannerError, match="no artifact"):
        CodeConfig().run(
            ScanContext(
                org_id=uuid4(),
                scan_id=uuid4(),
                root_asset=TARGET,
                profile="code",
                runtime=runtime,
            ),
            TARGET,
        )


def test_parse_config_output_persists_v2_languages_and_inventory_within_byte_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = {
        "version": 2,
        "status": "ok",
        "extraction": {
            "format": "zip",
            "files": 12,
            "total_bytes": 4096,
            "skipped": 0,
            "skipped_sample": [],
        },
        "findings": [],
        "skipped_files": {"vendored": 0, "generated": 0, "minified": 0, "large": 0},
        "findings_truncated": False,
        "capped_rules": [],
        "inventory": {
            "languages": ["Python", "TypeScript"],
            "manifests": ["pyproject.toml", "Dockerfile", ".github/workflows/deploy.yml"],
            "entrypoints": [
                {"path": "Dockerfile", "exposed_ports": ["8000"], "command": "gunicorn"}
            ],
            "ci_deploy_targets": [
                {
                    "path": ".github/workflows/deploy.yml",
                    "job": "deploy",
                    "environment": "production",
                    "actions": ["aws-actions/configure-aws-credentials"],
                }
            ],
        },
    }
    res = SandboxResult(
        exit_code=0,
        stdout=json.dumps(payload).encode("utf-8"),
        timed_out=False,
        output_exceeded=False,
    )
    output = parse_config_output(res, target=TARGET)
    details = output.observations[0].details
    assert details["languages"] == ["Python", "TypeScript"]
    repo_inv = details["repo_inventory"]
    assert isinstance(repo_inv, dict)
    assert repo_inv["manifests"] == [
        "pyproject.toml",
        "Dockerfile",
        ".github/workflows/deploy.yml",
    ]
    assert repo_inv["entrypoints"] == [
        {"path": "Dockerfile", "exposed_ports": ["8000"], "command": "gunicorn"}
    ]

    # Tight byte cap trims inventory cleanly while keeping observation valid.
    monkeypatch.setattr(config_output, "MAX_ASSET_DETAILS_BYTES", 450)
    capped = parse_config_output(res, target=TARGET)
    assert (
        len(json.dumps(capped.observations[0].details).encode("utf-8"))
        <= config_output.MAX_ASSET_DETAILS_BYTES
    )

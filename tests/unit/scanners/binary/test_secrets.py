"""Unit tests for `binary.secrets` rules, contract parser, and scanner plugin (#103)."""

import hashlib
import json
from uuid import uuid4

import pytest
from tests.scanner_fixtures import FakeSandboxRunner
from tests.unit.infra.test_scope_guard import StubDns, StubHttp

from attacksurf.domain.assets import AssetType
from attacksurf.domain.findings import Confidence, Severity
from attacksurf.domain.net import ScannerRuntime
from attacksurf.domain.rules import RULES
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scanners import AssetRef, ScanContext, ScannerError
from attacksurf.domain.scope import HttpPermission, ScopePolicyError
from attacksurf.domain.secrets import UnconfiguredSecretHasher
from attacksurf.infra.crypto import HmacSecretHasher
from attacksurf.infra.scope_guard import ScopeGuard, UnverifiedOwnership
from attacksurf.scanners.binary.secrets import BinarySecrets
from attacksurf.scanners.binary.secrets_output import (
    MAX_OCCURRENCES,
    map_binary_gitleaks_rule,
    parse_binary_secrets_output,
)

TARGET = AssetRef(type=AssetType.BINARY, value="sha256:" + "a" * 64)
SHA_A = hashlib.sha256(b"fake-aws-key-material").hexdigest()
SHA_B = hashlib.sha256(b"other-secret-material").hexdigest()


@pytest.mark.parametrize(
    ("gitleaks_rule", "catalog_rule"),
    [
        ("aws-access-token", "binary.secrets.aws_access_key"),
        ("github-pat", "binary.secrets.github_token"),
        ("gitlab-pat", "binary.secrets.gitlab_token"),
        ("private-key", "binary.secrets.private_key"),
        ("slack-webhook-url", "binary.secrets.slack_webhook"),
        ("slack-bot-token", "binary.secrets.slack_token"),
        ("stripe-access-token", "binary.secrets.stripe_key"),
        ("gcp-api-key", "binary.secrets.google_api_key"),
        ("generic-api-key", "binary.secrets.generic_api_key"),
        ("some-future-detector", "binary.secrets.other"),
    ],
)
def test_map_binary_gitleaks_rule_covers_catalog_and_fallback(
    gitleaks_rule: str, catalog_rule: str
) -> None:
    assert catalog_rule in RULES
    assert map_binary_gitleaks_rule(gitleaks_rule) == catalog_rule


def test_parse_binary_secrets_dedupes_hashes_per_org_and_emits_endpoints() -> None:
    org_a, org_b = uuid4(), uuid4()
    hasher = HmacSecretHasher(b"x" * 32)
    payload = {
        "version": 1,
        "status": "ok",
        "format": "elf",
        "extraction": {"sources_scanned": 3, "strings_bytes": 512, "truncated": False},
        "findings": [
            {
                "rule": "aws-access-token",
                "source": ".rodata",
                "encoding": "ascii",
                "preview": "AKIA…WXYZ",
                "sha256": SHA_A,
            },
            {
                "rule": "aws-access-token",
                "source": ".data",
                "encoding": "utf-16le",
                "preview": "AKIA…WXYZ",
                "sha256": SHA_A,
            },
            {
                "rule": "custom-rule",
                "source": ".rodata",
                "encoding": "ascii",
                "preview": "…78",
                "sha256": SHA_B,
            },
        ],
        "references": [
            {"host": "api.acme.com", "scheme": "https", "port": None, "in_config": False},
            {"host": "legacy.acme.com", "scheme": "http", "port": 8080, "in_config": False},
            {"host": "localhost", "scheme": "http", "port": 3000, "in_config": False},
            {"host": "127.0.0.1", "scheme": "http", "port": 8000, "in_config": False},
            {"host": "10.0.0.4", "scheme": "http", "port": None, "in_config": True},
            {"host": "db.internal", "scheme": None, "port": None, "in_config": True},
        ],
    }
    raw = json.dumps(payload).encode()

    out_a = parse_binary_secrets_output(
        SandboxResult(0, raw), org_id=org_a, target=TARGET, secret_hasher=hasher
    )
    out_b = parse_binary_secrets_output(
        SandboxResult(0, raw), org_id=org_b, target=TARGET, secret_hasher=hasher
    )

    by_rule = {f.rule_id: f for f in out_a.findings}
    aws = by_rule["binary.secrets.aws_access_key"]
    assert aws.confidence is Confidence.HIGH
    assert aws.location.startswith("secret:")
    assert SHA_A not in aws.location
    assert SHA_A not in json.dumps(aws.evidence[0].data)
    assert aws.evidence[0].data["preview"] == "AKIA…WXYZ"
    assert aws.evidence[0].data["occurrences"] == [
        {"source": ".data", "encoding": "utf-16le"},
        {"source": ".rodata", "encoding": "ascii"},
    ]

    other = by_rule["binary.secrets.other"]
    assert other.remediation_context == {"target": TARGET.value, "gitleaks_rule": "custom-rule"}

    # Same secret yields different org-scoped locations across tenants.
    aws_b = next(f for f in out_b.findings if f.rule_id == "binary.secrets.aws_access_key")
    assert aws.location != aws_b.location

    internal = by_rule["binary.references.internal_host"]
    assert RULES[internal.rule_id].default_severity is Severity.INFO
    assert internal.evidence[0].data == {
        "hosts": ["10.0.0.4", "127.0.0.1", "db.internal", "localhost"],
        "truncated": False,
    }

    cleartext = by_rule["binary.network.cleartext_endpoint"]
    assert RULES[cleartext.rule_id].default_severity is Severity.INFO
    assert cleartext.evidence[0].data == {
        "endpoints": ["http://10.0.0.4", "http://legacy.acme.com:8080"],
        "truncated": False,
    }
    assert out_a.observations[0].details == {
        "secrets_scan": {
            "format": "elf",
            "sources_scanned": 3,
            "strings_bytes": 512,
            "truncated": False,
        }
    }
    assert out_a.static_references is not None
    assert len(out_a.static_references) == 6


def test_parse_binary_secrets_caps_occurrences_at_twenty() -> None:
    hasher = HmacSecretHasher(b"y" * 32)
    payload = {
        "version": 1,
        "status": "ok",
        "format": "apk",
        "extraction": {"sources_scanned": 25, "strings_bytes": 1000, "truncated": False},
        "findings": [
            {
                "rule": "aws-access-token",
                "source": f"classes{i}.dex",
                "encoding": "utf-8",
                "preview": "AKIA…WXYZ",
                "sha256": SHA_A,
            }
            for i in range(MAX_OCCURRENCES + 5)
        ],
        "references": [],
    }
    out = parse_binary_secrets_output(
        SandboxResult(0, json.dumps(payload).encode()),
        org_id=uuid4(),
        target=TARGET,
        secret_hasher=hasher,
    )
    ev = out.findings[0].evidence[0].data
    assert len(ev["occurrences"]) == MAX_OCCURRENCES  # type: ignore[arg-type]
    assert ev["occurrences_truncated"] is True


@pytest.mark.parametrize(
    "result",
    [
        SandboxResult(None, b"", timed_out=True),
        SandboxResult(0, b"{}", output_exceeded=True),
        SandboxResult(0, b"not json"),
        SandboxResult(0, b'{"version":1,"version":1}'),
        SandboxResult(
            0,
            json.dumps(
                {
                    "version": 1,
                    "status": "ok",
                    "format": "elf",
                    "extraction": {"sources_scanned": 1, "strings_bytes": 1, "truncated": False},
                    "findings": [
                        {
                            "rule": "aws-access-token",
                            "source": ".rodata",
                            "encoding": "ascii",
                            "preview": "AKIArawsecretWXYZ",
                            "sha256": SHA_A,
                        }
                    ],
                }
            ).encode(),
        ),
        SandboxResult(
            3, json.dumps({"version": 1, "status": "rejected", "reason": "ratio_cap"}).encode()
        ),
        SandboxResult(
            4, json.dumps({"version": 1, "status": "error", "reason": "tool_failed"}).encode()
        ),
    ],
)
def test_parse_binary_secrets_rejects_invalid_or_failure_outputs(result: SandboxResult) -> None:
    with pytest.raises(ScannerError):
        parse_binary_secrets_output(
            result, org_id=uuid4(), target=TARGET, secret_hasher=HmacSecretHasher(b"z" * 32)
        )


def test_parse_binary_secrets_requires_configured_secret_hasher() -> None:
    payload = json.dumps(
        {
            "version": 1,
            "status": "ok",
            "format": "elf",
            "extraction": {"sources_scanned": 1, "strings_bytes": 10, "truncated": False},
            "findings": [
                {
                    "rule": "aws-access-token",
                    "source": ".rodata",
                    "encoding": "ascii",
                    "preview": "AKIA…WXYZ",
                    "sha256": SHA_A,
                }
            ],
        }
    ).encode()
    with pytest.raises(ScannerError, match="Secret hashing"):
        parse_binary_secrets_output(
            SandboxResult(0, payload),
            org_id=uuid4(),
            target=TARGET,
            secret_hasher=UnconfiguredSecretHasher(),
        )


def test_binary_secrets_plugin_and_scope_guard_admission() -> None:
    scanner = BinarySecrets()
    assert scanner.name == "binary.secrets"
    assert scanner.queue == "analysis"
    assert scanner.asset_types == frozenset({AssetType.BINARY})
    assert scanner.grant.http is HttpPermission.NONE
    assert scanner.grant.sandbox_analyzers == frozenset({"binary-secrets"})

    sandbox = FakeSandboxRunner(
        SandboxResult(
            0,
            json.dumps(
                {
                    "version": 1,
                    "status": "ok",
                    "format": "ipa",
                    "extraction": {"sources_scanned": 0, "strings_bytes": 0, "truncated": False},
                    "findings": [],
                    "references": [],
                }
            ).encode(),
        )
    )
    gate = ScopeGuard(
        dns=StubDns(),  # type: ignore[arg-type]
        http=StubHttp(),  # type: ignore[arg-type]
        ownership=UnverifiedOwnership(),
        sandbox=sandbox,
        secret_hasher=HmacSecretHasher(b"k" * 32),
    )
    ctx = ScanContext(uuid4(), uuid4(), TARGET, "binary_static", artifact_id=uuid4())
    runtime = gate.check(ctx, TARGET, scanner)
    assert isinstance(runtime, ScannerRuntime)
    out = scanner.run(
        ScanContext(
            uuid4(), uuid4(), TARGET, "binary_static", runtime=runtime, artifact_id=uuid4()
        ),
        TARGET,
    )
    assert out.findings == ()
    assert sandbox.calls[0][0] == "binary-secrets"

    with pytest.raises(ScopePolicyError):
        gate.check(ctx, AssetRef(type=AssetType.DOMAIN, value="acme.com"), scanner)

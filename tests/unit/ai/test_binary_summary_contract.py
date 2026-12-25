"""Binary/app risk summary AI contract, validation, and leak-prevention tests (#110)."""

import json
import secrets
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr, ValidationError

from attacksurf.ai.binary_summary import (
    BINARY_SUMMARY_PROMPT_VERSION,
    MAX_BINARY_SUMMARY_FINDINGS,
    BinaryCapabilityFacts,
    BinaryComponentFact,
    BinaryFacts,
    BinaryPrivacySdkFact,
    BinarySummaryFinding,
    BinarySummaryFindingTriage,
    BinarySummaryInput,
    BinaryVersionDiff,
    build_binary_summary_messages,
    prepare_binary_summary,
    summarize_binary,
    validate_binary_summary,
)
from attacksurf.ai.schemas import (
    BinaryCapabilities,
    BinarySummary,
    FalsePositiveLikelihood,
    KeyRisk,
    TriagePriority,
)
from attacksurf.domain.findings import Severity
from attacksurf.domain.llm import KeySource, LLMConfig, ProviderKind
from tests.fakes import FakeLLMProvider

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "fixtures" / "ai" / "binary_summary_schema.json"
NOW = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)
_CONFIG = LLMConfig(
    provider=ProviderKind.ANTHROPIC,
    model="claude-sonnet-4-5",
    api_key=SecretStr("test-key"),
    source=KeySource.INSTANCE,
)


def _sample_input(
    *,
    f1_id: UUID | None = None,
    f2_id: UUID | None = None,
    title: str = "Android APK allows cleartext HTTP traffic",
    location: str = "AndroidManifest.xml",
    rationale: str = "Network app permits cleartext transport to external endpoints.",
    extra_signing: dict[str, object] | None = None,
    version_diff: BinaryVersionDiff | None = None,
) -> BinarySummaryInput:
    first = f1_id or uuid4()
    second = f2_id or uuid4()
    signing: dict[str, object] = {"signed": True, "schemes": ["v2"], "has_debug_cert": False}
    if extra_signing:
        signing.update(extra_signing)
    return BinarySummaryInput(
        facts=BinaryFacts(
            format="apk",
            platform="android",
            display_name="com.acme.payments",
            filename="acme-payments-2.0.apk",
            package_id="com.acme.payments",
            version="2.0.0 (200)",
            arch_summary="arm64-v8a",
            size_bytes=12_345_678,
            short_sha256="abcdef123456",
            file_types=("shared_library",),
            app_hints=("mobile_app", "network_facing"),
            build_hints=("release_signed",),
            signing_summary=MappingProxyType(signing),
            hardening_summary=MappingProxyType(
                {
                    "slices": 1,
                    "stripped_slices": 1,
                    "signed_slices": 0,
                    "missing_mitigations": ["nx"],
                }
            ),
            frameworks=("OkHttp", "Firebase Analytics"),
            components=(BinaryComponentFact(name="OpenSSL", version="1.1.1", vulnerable=True),),
            privacy_sdks=(
                BinaryPrivacySdkFact(
                    name="Firebase Analytics",
                    package="com.google.firebase:firebase-analytics",
                    category="analytics",
                    versions=("21.5.0",),
                ),
            ),
            tracker_categories=("analytics",),
            capabilities=BinaryCapabilityFacts(
                network_libraries=("libssl.so.3",),
                crypto_libraries=("libcrypto.so.3",),
                ipc_signals=("activity:com.acme.DeepLinkActivity (unprotected)",),
                dangerous_permissions=("android.permission.CAMERA",),
                other_permissions=("android.permission.INTERNET",),
                total_permissions_count=2,
                linked_assets=("api.acme.example (subdomain)",),
                external_references=("https://tracker.example/events",),
                mobile_posture=MappingProxyType({"cleartext_permitted": True, "debuggable": False}),
            ),
        ),
        version_diff=version_diff,
        rescan_changes=None,
        findings=(
            BinarySummaryFinding(
                ref="F1",
                finding_id=first,
                rule_id="binary.android.cleartext_traffic",
                category="mobile",
                title=title,
                severity=Severity.HIGH,
                location=location,
                triage=BinarySummaryFindingTriage(
                    priority=TriagePriority.P1,
                    adjusted_severity=Severity.HIGH,
                    false_positive_likelihood=FalsePositiveLikelihood.LOW,
                    rationale=rationale,
                ),
            ),
            BinarySummaryFinding(
                ref="F2",
                finding_id=second,
                rule_id="binary.components.known_vulnerable",
                category="components",
                title="Vulnerable OpenSSL 1.1.1",
                severity=Severity.CRITICAL,
                location="lib/arm64-v8a/libcrypto.so",
            ),
        ),
    )


def _sample_reply(top_risks: list[KeyRisk] | None = None) -> BinarySummary:
    return BinarySummary(
        headline="Android APK allows cleartext HTTP and bundles vulnerable OpenSSL.",
        overview="Android APK (com.acme.payments 2.0.0) for arm64-v8a with v2 signing.",
        capabilities=BinaryCapabilities(
            network="Uses libssl and permits cleartext HTTP.",
            crypto="Bundles libcrypto / OpenSSL 1.1.1.",
            ipc="Exports unprotected DeepLinkActivity.",
            permissions="Requests CAMERA and INTERNET.",
        ),
        privacy_sdks="Embeds Firebase Analytics (analytics).",
        top_risks=top_risks
        if top_risks is not None
        else [KeyRisk(finding_ref="F1", why="Cleartext traffic exposes credentials.")],
        changes="Initial analyzed version.",
        next_actions=["Disable cleartext traffic and upgrade OpenSSL."],
    )


def test_binary_summary_schema_matches_pinned_snapshot() -> None:
    expected = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert BinarySummary.model_json_schema() == expected


def test_binary_summary_schema_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        BinarySummary.model_validate(
            {
                "headline": "Short headline.",
                "overview": "Android APK.",
                "capabilities": {"network": "", "crypto": "", "ipc": "", "permissions": ""},
                "privacy_sdks": "",
                "top_risks": [],
                "changes": "Initial build.",
                "next_actions": [],
                "extra": "nope",
            }
        )
    with pytest.raises(ValidationError):
        BinaryCapabilities.model_validate({"network": "", "unexpected": "nope"})


def test_validate_binary_summary_keeps_only_real_unique_finding_ids() -> None:
    f1_id = uuid4()
    f2_id = uuid4()
    summary_input = _sample_input(f1_id=f1_id, f2_id=f2_id)
    reply = _sample_reply(
        top_risks=[
            KeyRisk(finding_ref="F1", why="Cleartext traffic."),
            KeyRisk(finding_ref="F99", why="Hallucinated finding."),
            KeyRisk(finding_ref="F1", why="Duplicate ref must be dropped."),
            KeyRisk(finding_ref="F2", why="Vulnerable OpenSSL."),
        ]
    )

    validated = validate_binary_summary(summary_input, reply)

    assert [(r.finding_id, r.why) for r in validated.top_risks] == [
        (f1_id, "Cleartext traffic."),
        (f2_id, "Vulnerable OpenSSL."),
    ]
    stored = validated.to_stored(
        prompt_version=BINARY_SUMMARY_PROMPT_VERSION,
        config=_CONFIG,
        generated_at=NOW,
    )
    assert stored.kind == "binary"
    assert stored.prompt_version == BINARY_SUMMARY_PROMPT_VERSION


def test_prepare_binary_summary_redacts_secrets_drops_pii_bytes_and_hides_ids() -> None:
    token = "ghp_" + secrets.token_hex(18)
    f1_id = uuid4()
    f2_id = uuid4()
    secret_loc = "secret:" + "a" * 32
    summary_input = _sample_input(
        f1_id=f1_id,
        f2_id=f2_id,
        title=f"Leaked header Bearer {token}",
        location=secret_loc,
        rationale="NUL\x00byte must be omitted",
        extra_signing={
            "subject": "CN=Alice Example,O=Private Org",
            "issuer": "CN=Alice Example,O=Private Org",
            "sha256": "b" * 64,
            "bytes": b"\x00\x01\x02",
            "disassembly": "mov eax, 1",
            "raw_strings": "dump",
        },
        version_diff=BinaryVersionDiff(
            previous_version="1.0.0 (100)",
            previous_short_sha256="111122223333",
            added_permissions=("android.permission.CAMERA",),
            added_endpoints=("https://api.acme.example",),
            updated_components=("OpenSSL: 1.1.0 -> 1.1.1",),
            previous_open_findings=1,
            current_open_findings=2,
            new_finding_rules=("binary.android.cleartext_traffic",),
        ),
    )

    prepared = prepare_binary_summary(summary_input)
    joined = "\n".join(msg.content for msg in prepared.messages)

    assert prepared.redactions >= 1
    assert token not in joined
    assert secret_loc not in joined
    assert "secret:\\u003credacted\\u003e" in joined
    assert "[binary data omitted]" in joined
    assert "Alice Example" not in joined
    assert "Private Org" not in joined
    assert "b" * 64 not in joined
    assert "mov eax, 1" not in joined
    assert "raw_strings" not in joined
    assert str(f1_id) not in joined
    assert str(f2_id) not in joined
    assert "<scan_data>" in joined
    assert "1.0.0 (100)" in joined
    assert "android.permission.CAMERA" in joined


def test_build_binary_summary_messages_and_summarize_binary_use_fake_provider() -> None:
    summary_input = _sample_input()
    reply = _sample_reply()
    provider = FakeLLMProvider(reply.model_dump_json())

    result = summarize_binary(provider, summary_input)

    assert result.parsed == reply
    assert len(provider.calls) == 1
    assert provider.calls[0].schema is BinarySummary
    assert list(provider.calls[0].messages) == build_binary_summary_messages(summary_input)


def test_binary_summary_input_validates_caps_pattern_and_uniqueness() -> None:
    base_facts = BinaryFacts(format="elf", platform="linux", display_name="svc")
    too_many = tuple(
        BinarySummaryFinding(
            ref=f"F{i}",
            finding_id=uuid4(),
            rule_id="binary.hardening.no_nx",
            category="hardening",
            title=f"Finding {i}",
            severity=Severity.LOW,
            location="",
        )
        for i in range(1, MAX_BINARY_SUMMARY_FINDINGS + 2)
    )
    with pytest.raises(ValueError, match="at most"):
        BinarySummaryInput(
            facts=base_facts, version_diff=None, rescan_changes=None, findings=too_many
        )

    with pytest.raises(ValueError, match="F1 to F99"):
        BinarySummaryInput(
            facts=base_facts,
            version_diff=None,
            rescan_changes=None,
            findings=(
                BinarySummaryFinding(
                    ref="BAD",
                    finding_id=uuid4(),
                    rule_id="binary.hardening.no_nx",
                    category="hardening",
                    title="Invalid ref",
                    severity=Severity.LOW,
                    location="",
                ),
            ),
        )

    with pytest.raises(ValueError, match="unique"):
        BinarySummaryInput(
            facts=base_facts,
            version_diff=None,
            rescan_changes=None,
            findings=(too_many[0], too_many[0]),
        )

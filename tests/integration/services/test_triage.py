"""Triage selection and storage (ADR 0029): which findings a scan sends, and where judgments go."""

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import pytest
from pydantic import SecretStr
from sqlalchemy.orm import Session

from attacksurf.ai.schemas import CodeFindingTriage, FindingTriage, StoredTriage
from attacksurf.ai.triage import (
    TRIAGE_BINARY_PROMPT_VERSION,
    TRIAGE_CODE_PROMPT_VERSION,
    TRIAGE_PROMPT_VERSION,
    TriageCacheInput,
    code_context_digest,
    triage_cache_key,
)
from attacksurf.domain.assets import AssetSource, AssetType
from attacksurf.domain.findings import Confidence, EvidenceKind, FindingStatus, Severity
from attacksurf.domain.llm import KeySource, LLMConfig, ProviderKind
from attacksurf.infra.db.models import Asset, Evidence, Finding, FindingObservation, Scan
from attacksurf.services.assets import record_asset
from attacksurf.services.finding_views import get_finding_detail
from attacksurf.services.triage import (
    assets_to_triage,
    binary_context_digests,
    build_asset_batch,
    finding_cache_key,
    store_triage,
    stored_triage,
    triage_is_stale,
    url_context_digests,
)
from attacksurf.services.triage_views import get_scan_triage
from tests.integration.factories import T0, make_finding, make_scan

MODEL = "muse-spark-1.3"
NOW = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)


def _config(model: str = MODEL) -> LLMConfig:
    return LLMConfig(
        provider=ProviderKind.ANTHROPIC,
        model=model,
        api_key=SecretStr("instance-key"),
        source=KeySource.INSTANCE,
    )


def _subdomain(session: Session, scan: Scan, name: str = "cdn") -> Asset:
    return record_asset(
        session,
        scan.org_id,
        AssetType.SUBDOMAIN,
        f"{name}.acme.example",
        source=AssetSource.DISCOVERED,
        parent_id=scan.root_asset_id,
    )


def _observed(session: Session, scan: Scan, asset_id: UUID, **fields: Any) -> Finding:
    finding = make_finding(session, scan.org_id, asset_id, **fields)
    session.add(
        FindingObservation(
            org_id=scan.org_id, scan_id=scan.id, finding_id=finding.id, severity=finding.severity
        )
    )
    session.flush()
    return finding


def _judgment(ref: str = "F1") -> FindingTriage:
    return FindingTriage.model_validate(
        {
            "ref": ref,
            "adjusted_severity": "critical",
            "confidence": "high",
            "false_positive_likelihood": "low",
            "priority": "P1",
            "rationale": "The record points at an unclaimed resource.",
            "exploitability": "Anyone can claim it.",
            "remediation_steps": ["Remove the record."],
        }
    )


def _judge(session: Session, finding: Finding, model: str = MODEL) -> None:
    digest = url_context_digests(session, finding.org_id, [finding.asset_id]).get(finding.asset_id)
    finding.ai_triage = StoredTriage.from_judgment(
        _judgment(),
        prompt_version=TRIAGE_PROMPT_VERSION,
        config=_config(model),
        cache_key=finding_cache_key(finding, model, context_digest=digest),
        triaged_at=NOW,
    ).model_dump(mode="json")
    session.flush()


def _assets(session: Session, scan: Scan, *, include_info: bool = False) -> list[UUID]:
    return assets_to_triage(session, scan.org_id, scan.id, model=MODEL, include_info=include_info)


def _rules(
    session: Session, scan: Scan, asset_id: UUID, *, include_info: bool = False
) -> list[str]:
    planned = build_asset_batch(
        session, scan.org_id, scan.id, asset_id, model=MODEL, include_info=include_info
    )
    return [] if planned is None else [finding.rule_id for finding in planned.batch.findings]


# --- Which findings a scan sends -----------------------------------------------------------


def test_assets_with_untriaged_findings_are_listed(db_session: Session) -> None:
    scan = make_scan(db_session)
    with_findings = _subdomain(db_session, scan, "cdn")
    _subdomain(db_session, scan, "www")
    _observed(db_session, scan, with_findings.id)

    assert _assets(db_session, scan) == [with_findings.id]


def test_only_findings_this_scan_observed_are_sent(db_session: Session) -> None:
    scan = make_scan(db_session)
    make_finding(db_session, scan.org_id, scan.root_asset_id, rule_id="dns.caa.missing")
    _observed(db_session, scan, scan.root_asset_id, rule_id="dns.email.spf_missing")

    assert _rules(db_session, scan, scan.root_asset_id) == ["dns.email.spf_missing"]


@pytest.mark.parametrize(
    ("status", "sent"),
    [
        (FindingStatus.OPEN, True),
        (FindingStatus.REGRESSED, True),
        (FindingStatus.FIXED, False),
        (FindingStatus.ACCEPTED_RISK, False),
        (FindingStatus.FALSE_POSITIVE, False),
    ],
)
def test_only_active_findings_are_sent(
    db_session: Session, status: FindingStatus, sent: bool
) -> None:
    scan = make_scan(db_session)
    _observed(db_session, scan, scan.root_asset_id, status=status)

    assert bool(_rules(db_session, scan, scan.root_asset_id)) is sent


def test_source_suppressed_findings_are_not_selected_for_triage(db_session: Session) -> None:
    scan = make_scan(db_session)
    finding = _observed(db_session, scan, scan.root_asset_id, rule_id="dns.caa.missing")
    finding.suppressed = True
    finding.suppression_reason = "gitleaksignore"
    assert _assets(db_session, scan) == []
    _observed(db_session, scan, scan.root_asset_id, rule_id="dns.email.spf_missing")
    assert _rules(db_session, scan, scan.root_asset_id) == ["dns.email.spf_missing"]


@pytest.mark.parametrize("include_info", [False, True])
def test_info_findings_are_sent_only_when_included(db_session: Session, include_info: bool) -> None:
    scan = make_scan(db_session)
    _observed(db_session, scan, scan.root_asset_id, severity=Severity.INFO)

    rules = _rules(db_session, scan, scan.root_asset_id, include_info=include_info)

    assert bool(rules) is include_info
    assert bool(_assets(db_session, scan, include_info=include_info)) is include_info


def test_a_current_judgment_is_not_sent_again(db_session: Session) -> None:
    scan = make_scan(db_session)
    _judge(db_session, _observed(db_session, scan, scan.root_asset_id))

    assert _rules(db_session, scan, scan.root_asset_id) == []
    assert _assets(db_session, scan) == []


def test_a_judgment_from_another_model_is_sent_again(db_session: Session) -> None:
    scan = make_scan(db_session)
    _judge(db_session, _observed(db_session, scan, scan.root_asset_id), model="older-model")

    assert _rules(db_session, scan, scan.root_asset_id) == ["dns.email.dmarc_missing"]


def test_changed_evidence_is_sent_again(db_session: Session) -> None:
    scan = make_scan(db_session)
    finding = _observed(db_session, scan, scan.root_asset_id)
    _judge(db_session, finding)
    finding.evidence_digest = "f" * 64  # a later scan saw different evidence
    db_session.flush()

    assert _rules(db_session, scan, scan.root_asset_id) == ["dns.email.dmarc_missing"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("severity", Severity.CRITICAL),
        ("confidence", Confidence.LOW),
        ("title", "DMARC record missing"),
        ("description", "Reworded by a rule catalog update."),
    ],
)
def test_a_changed_finding_the_prompt_shows_is_sent_again(
    db_session: Session, field: str, value: object
) -> None:
    # Regression: a later scan updated these (`_upsert_finding`) under the same fingerprint and
    # evidence, the model had judged the old values, and the stale judgment counted as current.
    scan = make_scan(db_session)
    finding = _observed(db_session, scan, scan.root_asset_id)
    _judge(db_session, finding)
    setattr(finding, field, value)
    db_session.flush()

    assert _rules(db_session, scan, scan.root_asset_id) == ["dns.email.dmarc_missing"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("severity", Severity.CRITICAL),
        ("confidence", Confidence.LOW),
        ("title", "DMARC record missing"),
        ("description", "Reworded by a rule catalog update."),
        ("evidence_digest", "f" * 64),
    ],
)
def test_a_judgment_goes_stale_when_its_finding_changes(
    db_session: Session, field: str, value: object
) -> None:
    # Regression: pages showed the old judgment as current until a new run replaced it, which
    # never happens when that run is skipped or fails.
    scan = make_scan(db_session)
    finding = _observed(db_session, scan, scan.root_asset_id)
    _judge(db_session, finding)
    stored = stored_triage(finding)
    assert stored is not None
    assert not triage_is_stale(finding, stored)

    setattr(finding, field, value)

    assert triage_is_stale(finding, stored)


def test_a_judgment_by_another_model_is_not_stale(db_session: Session) -> None:
    # A new model or prompt version schedules a fresh judgment, but the old one still describes
    # this finding as it is: only a change to the finding makes a judgment stale.
    scan = make_scan(db_session)
    finding = _observed(db_session, scan, scan.root_asset_id)
    _judge(db_session, finding, model="older-model")
    stored = stored_triage(finding)
    assert stored is not None

    assert not triage_is_stale(finding, stored)


def test_a_stored_judgment_that_does_not_parse_counts_as_untriaged(db_session: Session) -> None:
    scan = make_scan(db_session)
    finding = _observed(db_session, scan, scan.root_asset_id)
    finding.ai_triage = {"written": "by an older version"}
    db_session.flush()

    assert stored_triage(finding) is None
    assert _rules(db_session, scan, scan.root_asset_id) == ["dns.email.dmarc_missing"]


def test_another_orgs_findings_never_enter_a_batch(db_session: Session) -> None:
    scan = make_scan(db_session)
    _observed(db_session, scan, scan.root_asset_id)
    other = make_scan(db_session, "other")

    assert assets_to_triage(db_session, other.org_id, scan.id, model=MODEL, include_info=True) == []
    assert (
        build_asset_batch(
            db_session, other.org_id, scan.id, scan.root_asset_id, model=MODEL, include_info=True
        )
        is None
    )


# --- One asset's batch ---------------------------------------------------------------------


def test_a_batch_numbers_refs_most_severe_first(db_session: Session) -> None:
    scan = make_scan(db_session)
    low = _observed(
        db_session, scan, scan.root_asset_id, rule_id="dns.caa.missing", severity=Severity.LOW
    )
    critical = _observed(
        db_session,
        scan,
        scan.root_asset_id,
        rule_id="dns.takeover.dangling_cname",
        severity=Severity.CRITICAL,
    )

    planned = build_asset_batch(
        db_session, scan.org_id, scan.id, scan.root_asset_id, model=MODEL, include_info=False
    )

    assert planned is not None
    assert planned.asset_id == scan.root_asset_id
    assert planned.batch.asset_value == "acme.example"
    assert planned.batch.asset_type is AssetType.DOMAIN
    assert [(f.ref, f.rule_id) for f in planned.batch.findings] == [
        ("F1", "dns.takeover.dangling_cname"),
        ("F2", "dns.caa.missing"),
    ]
    assert planned.finding_ids == {"F1": critical.id, "F2": low.id}
    assert planned.cache_keys["F1"] == finding_cache_key(critical, MODEL)


def test_a_batch_holds_twenty_findings_and_the_rest_come_next(db_session: Session) -> None:
    scan = make_scan(db_session)
    for index in range(25):
        _observed(db_session, scan, scan.root_asset_id, location=f"selector{index:02d}")

    first = build_asset_batch(
        db_session, scan.org_id, scan.id, scan.root_asset_id, model=MODEL, include_info=False
    )
    assert first is not None
    assert len(first.batch.findings) == 20
    store_triage(
        db_session,
        scan.org_id,
        first,
        {ref: _judgment(ref) for ref in first.finding_ids},
        config=_config(),
        triaged_at=NOW,
    )

    second = build_asset_batch(
        db_session, scan.org_id, scan.id, scan.root_asset_id, model=MODEL, include_info=False
    )
    assert second is not None
    assert len(second.batch.findings) == 5
    assert not set(second.finding_ids.values()) & set(first.finding_ids.values())


def test_a_batch_carries_each_findings_latest_evidence(db_session: Session) -> None:
    scan = make_scan(db_session)
    finding = _observed(db_session, scan, scan.root_asset_id)
    for minutes in range(7):
        db_session.add(
            Evidence(
                org_id=scan.org_id,
                finding_id=finding.id,
                kind=EvidenceKind.DNS_RECORD,
                data={"value": f"record {minutes}"},
                captured_at=T0 + timedelta(minutes=minutes),
            )
        )
    db_session.flush()

    planned = build_asset_batch(
        db_session, scan.org_id, scan.id, scan.root_asset_id, model=MODEL, include_info=False
    )

    assert planned is not None
    values = [dict(item.data)["value"] for item in planned.batch.findings[0].evidence]
    assert values == ["record 6", "record 5", "record 4", "record 3", "record 2"]


def test_nothing_to_triage_builds_no_batch(db_session: Session) -> None:
    scan = make_scan(db_session)

    assert (
        build_asset_batch(
            db_session, scan.org_id, scan.id, scan.root_asset_id, model=MODEL, include_info=True
        )
        is None
    )


# --- Storing judgments ---------------------------------------------------------------------


def test_store_triage_writes_judgments_without_touching_the_finding(db_session: Session) -> None:
    scan = make_scan(db_session)
    finding = _observed(db_session, scan, scan.root_asset_id, severity=Severity.MEDIUM)
    planned = build_asset_batch(
        db_session, scan.org_id, scan.id, scan.root_asset_id, model=MODEL, include_info=False
    )
    assert planned is not None

    stored = store_triage(
        db_session, scan.org_id, planned, {"F1": _judgment()}, config=_config(), triaged_at=NOW
    )

    assert stored == 1
    db_session.flush()  # a building block: its caller commits
    db_session.expire_all()
    refreshed = db_session.get(Finding, finding.id)
    assert refreshed is not None
    triage = stored_triage(refreshed)
    assert triage is not None
    assert triage.adjusted_severity is Severity.CRITICAL
    assert triage.cache_key == planned.cache_keys["F1"]
    assert triage.model == MODEL
    assert refreshed.severity is Severity.MEDIUM  # the scanner's severity stays
    assert refreshed.status is FindingStatus.OPEN  # the AI never changes the status


def test_store_triage_ignores_refs_outside_the_batch(db_session: Session) -> None:
    scan = make_scan(db_session)
    _observed(db_session, scan, scan.root_asset_id)
    planned = build_asset_batch(
        db_session, scan.org_id, scan.id, scan.root_asset_id, model=MODEL, include_info=False
    )
    assert planned is not None

    stored = store_triage(
        db_session, scan.org_id, planned, {"F7": _judgment("F7")}, config=_config(), triaged_at=NOW
    )

    assert stored == 0


def test_store_triage_never_writes_another_orgs_finding(db_session: Session) -> None:
    scan = make_scan(db_session)
    finding = _observed(db_session, scan, scan.root_asset_id)
    planned = build_asset_batch(
        db_session, scan.org_id, scan.id, scan.root_asset_id, model=MODEL, include_info=False
    )
    assert planned is not None
    other = make_scan(db_session, "other")

    stored = store_triage(
        db_session, other.org_id, planned, {"F1": _judgment()}, config=_config(), triaged_at=NOW
    )

    assert stored == 0
    db_session.flush()  # without it, a wrong write would be discarded and the test pass anyway
    db_session.expire_all()
    refreshed = db_session.get(Finding, finding.id)
    assert refreshed is not None
    assert refreshed.ai_triage is None


def test_url_batch_includes_web_context_headers_tech_and_other_findings(
    db_session: Session,
) -> None:
    scan = make_scan(db_session)
    url = record_asset(
        db_session,
        scan.org_id,
        AssetType.URL,
        "https://admin.acme.example/",
        source=AssetSource.DISCOVERED,
        parent_id=scan.root_asset_id,
    )
    url.details = {
        "web": {
            "status_code": 200,
            "title": "Acme Admin",
            "content_type": "text/html; charset=utf-8",
            "headers": {
                "server": "Apache/2.4.49",
                "set-cookie": "session=<redacted>",
                "authorization": "Bearer tok",
            },
        },
        "technologies": [
            {"name": "Apache HTTP Server", "version": "2.4.49", "categories": ["Web servers"]}
        ],
    }
    db_session.flush()
    vuln = _observed(
        db_session,
        scan,
        url.id,
        rule_id="web.components.known_vulnerable",
        title="Web component matches known vulnerabilities",
        severity=Severity.CRITICAL,
        location="apache http server",
    )
    admin_panel = _observed(
        db_session,
        scan,
        url.id,
        rule_id="web.exposure.admin_panel",
        title="Publicly reachable administrative or login interface",
        severity=Severity.INFO,
        location="/admin",
    )
    already_triaged = make_finding(
        db_session,
        scan.org_id,
        url.id,
        rule_id="web.headers.csp_missing",
        title="HTML response lacks Content-Security-Policy header",
        severity=Severity.LOW,
        location="csp",
    )
    _judge(db_session, already_triaged)
    fixed = make_finding(
        db_session,
        scan.org_id,
        url.id,
        rule_id="web.exposure.env_file",
        title="Fixed env",
        severity=Severity.CRITICAL,
        status=FindingStatus.FIXED,
        location="/.env",
    )
    other_org = make_scan(db_session, "other")
    make_finding(
        db_session,
        other_org.org_id,
        other_org.root_asset_id,
        rule_id="web.exposure.git_repo",
        title="Other org finding",
        severity=Severity.HIGH,
        location="/.git/HEAD",
    )

    planned = build_asset_batch(
        db_session, scan.org_id, scan.id, url.id, model=MODEL, include_info=False
    )

    assert planned is not None
    assert planned.finding_ids == {"F1": vuln.id}
    ctx = planned.batch.web_context
    assert ctx is not None
    assert ctx.host == "admin.acme.example"
    assert ctx.host_hints == ("admin",)
    assert ctx.status_code == 200
    assert ctx.title == "Acme Admin"
    assert ctx.headers == {"server": "Apache/2.4.49"}
    assert [tech.name for tech in ctx.technologies] == ["Apache HTTP Server"]
    other_rules = [other.rule_id for other in ctx.other_findings]
    assert admin_panel.rule_id in other_rules
    assert already_triaged.rule_id in other_rules
    assert vuln.rule_id not in other_rules
    assert fixed.rule_id not in other_rules
    assert "web.exposure.git_repo" not in other_rules


def test_triage_v1_judgment_stays_not_stale_while_v2_reschedules(db_session: Session) -> None:
    scan = make_scan(db_session)
    finding = _observed(db_session, scan, scan.root_asset_id)
    v1_key = triage_cache_key(
        "triage/v1",
        MODEL,
        TriageCacheInput(
            fingerprint=finding.fingerprint,
            evidence_digest=finding.evidence_digest,
            severity=finding.severity,
            confidence=finding.confidence,
            title=finding.title,
            description=finding.description,
        ),
    )
    finding.ai_triage = StoredTriage.from_judgment(
        _judgment(),
        prompt_version="triage/v1",
        config=_config(),
        cache_key=v1_key,
        triaged_at=NOW,
    ).model_dump(mode="json")
    db_session.flush()
    stored = stored_triage(finding)
    assert stored is not None
    assert not triage_is_stale(finding, stored)
    assert _rules(db_session, scan, scan.root_asset_id) == [finding.rule_id]


def test_url_triage_cache_invalidates_when_sibling_finding_is_added_or_fixed(
    db_session: Session,
) -> None:
    scan = make_scan(db_session)
    url = record_asset(
        db_session,
        scan.org_id,
        AssetType.URL,
        "https://admin.acme.example/",
        source=AssetSource.DISCOVERED,
        parent_id=scan.root_asset_id,
    )
    url.details = {
        "web": {
            "status_code": 200,
            "title": "Admin Console",
            "headers": {
                "server": "Apache",
                "date": "Fri, 28 Nov 2026 01:00:00 GMT",
                "x-request-id": "req-1",
            },
        },
        "technologies": [{"name": "Apache HTTP Server", "version": "2.4.49"}],
    }
    db_session.flush()
    vuln = _observed(
        db_session,
        scan,
        url.id,
        rule_id="web.components.known_vulnerable",
        title="Web component matches known vulnerabilities",
        severity=Severity.CRITICAL,
        location="apache http server",
    )

    first = build_asset_batch(
        db_session, scan.org_id, scan.id, url.id, model=MODEL, include_info=False
    )
    assert first is not None
    assert first.batch.web_context is not None
    assert first.batch.web_context.headers == {"server": "Apache"}
    store_triage(
        db_session, scan.org_id, first, {"F1": _judgment()}, config=_config(), triaged_at=NOW
    )
    db_session.flush()

    # Changing per-request volatile headers on the next probe must stay a cache hit.
    url.details = {
        "web": {
            "status_code": 200,
            "title": "Admin Console",
            "headers": {
                "server": "Apache",
                "date": "Fri, 28 Nov 2026 02:00:00 GMT",
                "x-request-id": "req-2",
            },
        },
        "technologies": [{"name": "Apache HTTP Server", "version": "2.4.49"}],
    }
    db_session.flush()

    assert _assets(db_session, scan) == []
    assert get_finding_detail(db_session, scan.org_id, vuln.id).ai_triage_stale is False
    assert get_scan_triage(db_session, scan.org_id, scan.id).rows[0].stale is False

    # Adding a sibling admin-panel finding must invalidate the URL component's cache and stale view.
    admin_panel = _observed(
        db_session,
        scan,
        url.id,
        rule_id="web.exposure.admin_panel",
        title="Publicly reachable administrative or login interface",
        severity=Severity.INFO,
        location="/admin",
    )
    digests = url_context_digests(db_session, scan.org_id, [url.id])
    stored = stored_triage(vuln)
    assert stored is not None
    assert triage_is_stale(vuln, stored, context_digest=digests[url.id]) is True
    assert get_finding_detail(db_session, scan.org_id, vuln.id).ai_triage_stale is True
    assert get_scan_triage(db_session, scan.org_id, scan.id).rows[0].stale is True

    second = build_asset_batch(
        db_session, scan.org_id, scan.id, url.id, model=MODEL, include_info=False
    )
    assert second is not None
    assert second.batch.web_context is not None
    assert [other.rule_id for other in second.batch.web_context.other_findings] == [
        "web.exposure.admin_panel"
    ]
    store_triage(
        db_session, scan.org_id, second, {"F1": _judgment()}, config=_config(), triaged_at=NOW
    )
    db_session.flush()
    assert _assets(db_session, scan) == []

    # Resolving the sibling admin-panel finding must likewise invalidate the cached judgment.
    admin_panel.status = FindingStatus.FIXED
    admin_panel.fixed_at = NOW
    db_session.flush()
    digests_after_fix = url_context_digests(db_session, scan.org_id, [url.id])
    stored_after = stored_triage(vuln)
    assert stored_after is not None
    assert triage_is_stale(vuln, stored_after, context_digest=digests_after_fix[url.id]) is True

    third = build_asset_batch(
        db_session, scan.org_id, scan.id, url.id, model=MODEL, include_info=False
    )
    assert third is not None
    assert third.batch.web_context is not None
    assert third.batch.web_context.other_findings == ()

    # Historical triage/v1 judgments on URLs are never marked stale by context_digest alone.
    v1_key = triage_cache_key(
        "triage/v1",
        MODEL,
        TriageCacheInput(
            fingerprint=vuln.fingerprint,
            evidence_digest=vuln.evidence_digest,
            severity=vuln.severity,
            confidence=vuln.confidence,
            title=vuln.title,
            description=vuln.description,
        ),
    )
    vuln.ai_triage = StoredTriage.from_judgment(
        _judgment(),
        prompt_version="triage/v1",
        config=_config(),
        cache_key=v1_key,
        triaged_at=NOW,
    ).model_dump(mode="json")
    db_session.flush()
    stored_v1 = stored_triage(vuln)
    assert stored_v1 is not None
    assert triage_is_stale(vuln, stored_v1, context_digest=digests_after_fix[url.id]) is False


# --- Repository code triage (#99, ADR 0037) ------------------------------------------------


def test_repo_and_binary_findings_are_selected_with_their_prompt_versions(
    db_session: Session,
) -> None:
    scan = make_scan(db_session)
    repo = record_asset(
        db_session, scan.org_id, AssetType.REPO, "github.com/acme/app", source=AssetSource.USER
    )
    binary = record_asset(
        db_session,
        scan.org_id,
        AssetType.BINARY,
        "sha256:" + "0" * 64,
        source=AssetSource.USER,
    )
    _observed(
        db_session,
        scan,
        repo.id,
        rule_id="code.sast.sqli",
        title="SQLi",
        location="src/app.py:10",
    )
    _observed(
        db_session,
        scan,
        binary.id,
        rule_id="binary.hardening.no_pie",
        title="No PIE",
        location="",
    )

    assert assets_to_triage(
        db_session, scan.org_id, scan.id, model=MODEL, include_info=False
    ) == sorted([repo.id, binary.id])
    planned_repo = build_asset_batch(
        db_session, scan.org_id, scan.id, repo.id, model=MODEL, include_info=False
    )
    assert planned_repo is not None
    assert planned_repo.prompt_version == TRIAGE_CODE_PROMPT_VERSION
    assert planned_repo.batch.code_snippets is False

    planned_binary = build_asset_batch(
        db_session, scan.org_id, scan.id, binary.id, model=MODEL, include_info=False
    )
    assert planned_binary is not None
    assert planned_binary.prompt_version == TRIAGE_BINARY_PROMPT_VERSION
    assert planned_binary.batch.binary_context is not None
    assert planned_binary.batch.code_snippets is False


def test_toggling_code_snippets_reschedules_triage_without_marking_stale(
    db_session: Session,
) -> None:
    scan = make_scan(db_session)
    repo = record_asset(
        db_session, scan.org_id, AssetType.REPO, "github.com/acme/app", source=AssetSource.USER
    )
    finding = _observed(
        db_session,
        scan,
        repo.id,
        rule_id="code.sast.sqli",
        title="SQLi",
        location="src/app.py:10",
    )
    planned_off = build_asset_batch(
        db_session,
        scan.org_id,
        scan.id,
        repo.id,
        model=MODEL,
        include_info=False,
        code_snippets=False,
    )
    assert planned_off is not None
    code_judgment = CodeFindingTriage.model_validate(
        {
            **_judgment().model_dump(),
            "likely_test_or_example": False,
            "reachability": "Unknown without snippet.",
            "dev_dependency_only": None,
            "fix_suggestion": "Parameterize query.",
        }
    )
    store_triage(
        db_session,
        scan.org_id,
        planned_off,
        {"F1": code_judgment},
        config=_config(),
        triaged_at=NOW,
    )
    db_session.flush()

    assert (
        assets_to_triage(
            db_session, scan.org_id, scan.id, model=MODEL, include_info=False, code_snippets=False
        )
        == []
    )
    # Turning snippets on schedules a new triage call...
    assert assets_to_triage(
        db_session, scan.org_id, scan.id, model=MODEL, include_info=False, code_snippets=True
    ) == [repo.id]
    # ...without marking the metadata-only judgment as "Outdated" on the finding.
    stored = stored_triage(finding)
    assert stored is not None
    assert stored.code_snippets is False
    assert stored.cache_key == finding_cache_key(
        finding,
        MODEL,
        context_digest=code_context_digest(False),
        prompt_version=TRIAGE_CODE_PROMPT_VERSION,
    )
    assert triage_is_stale(finding, stored) is False

    # Changing the finding itself still marks the triage/v3 judgment stale.
    finding.severity = Severity.CRITICAL
    db_session.flush()
    assert triage_is_stale(finding, stored) is True


# --- Binary triage (`triage/v4`, #109) -----------------------------------------------------


def test_binary_context_extraction_caching_and_staleness(db_session: Session) -> None:
    scan = make_scan(db_session)
    other_scan = make_scan(db_session, "other")
    apk = record_asset(
        db_session,
        scan.org_id,
        AssetType.BINARY,
        "sha256:" + "1" * 64,
        source=AssetSource.USER,
    )
    apk.details = {
        "upload": {
            "filename": "wallet-release.apk",
            "format_hint": "zip",
            "previous_asset_id": "should-never-appear",
        },
        "binary": {
            "format": "apk",
            "slices": [
                {
                    "format": "elf",
                    "arch": "arm64",
                    "bitness": 64,
                    "file_type": "shared_library",
                    "abi": "arm64-v8a",
                    "path": "lib/arm64-v8a/libcrypto.so",
                    "libraries": ["libssl.so.3", "libc.so.6"],
                    "stripped": True,
                    "signed": False,
                    "hardening": {"nx": True, "relro": "full"},
                }
            ],
        },
        "android": {
            "package": "com.acme.wallet",
            "version_name": "2.1.0",
            "min_sdk": 26,
            "target_sdk": 34,
            "effective_target_sdk": 34,
            "debuggable": True,
            "allow_backup": False,
            "uses_cleartext_traffic": False,
            "permissions": ["android.permission.CAMERA", "android.permission.INTERNET"],
            "dangerous_permissions": ["android.permission.CAMERA"],
            "exported_components": [{"kind": "provider", "protected": False, "is_launcher": False}],
            "deep_links": [{"scheme": "https", "host": "wallet.acme.example"}],
            "signing": {
                "signed": True,
                "schemes": ["v2", "v3"],
                "certificates": [
                    {
                        "subject": "CN=Release Engineer, emailAddress=rel@acme.example",
                        "issuer": "CN=Acme CA",
                        "is_debug": False,
                        "self_signed": False,
                    }
                ],
            },
        },
        "android_sdks": {
            "sdks": [
                {
                    "name": "Firebase Core",
                    "package": "com.google.firebase:firebase-common",
                    "is_tracker": False,
                    "vulnerable": False,
                }
            ]
        },
    }
    db_session.flush()
    debuggable = _observed(
        db_session,
        scan,
        apk.id,
        rule_id="binary.android.debuggable",
        title="Android APK has android:debuggable enabled",
        severity=Severity.HIGH,
        location="",
    )

    planned = build_asset_batch(
        db_session, scan.org_id, scan.id, apk.id, model=MODEL, include_info=False
    )
    assert planned is not None
    assert planned.prompt_version == TRIAGE_BINARY_PROMPT_VERSION
    ctx = planned.batch.binary_context
    assert ctx is not None
    assert ctx.format == "apk"
    assert ctx.platform == "android"
    assert ctx.filename == "wallet-release.apk"
    assert ctx.package_id == "com.acme.wallet"
    assert ctx.version == "2.1.0"
    assert ctx.permissions == ("android.permission.INTERNET", "android.permission.CAMERA")
    assert ctx.libraries == ("libssl.so.3", "libc.so.6")
    assert ctx.sdks == ("Firebase Core (com.google.firebase:firebase-common)",)
    assert "rel@acme.example" not in repr(ctx.signing_summary)
    assert "release_signed" in ctx.build_hints
    assert "filename_release" in ctx.build_hints
    assert "network_facing" in ctx.app_hints
    assert "uses_firebase_or_google_client" in ctx.app_hints
    assert "has_dangerous_permissions" in ctx.app_hints
    assert "has_exported_components" in ctx.app_hints

    store_triage(
        db_session,
        scan.org_id,
        planned,
        {"F1": _judgment()},
        config=_config(),
        triaged_at=NOW,
    )
    db_session.flush()

    assert assets_to_triage(db_session, scan.org_id, scan.id, model=MODEL, include_info=False) == []
    assert get_finding_detail(db_session, scan.org_id, debuggable.id).ai_triage_stale is False
    assert get_scan_triage(db_session, scan.org_id, scan.id).rows[0].stale is False
    # Tenant isolation: another org cannot resolve this binary's digest.
    assert binary_context_digests(db_session, other_scan.org_id, [apk.id]) == {}

    # Adding a sibling finding invalidates cache and marks finding/scan views stale.
    _observed(
        db_session,
        scan,
        apk.id,
        rule_id="binary.android.cleartext_traffic",
        title="Cleartext permitted",
        severity=Severity.MEDIUM,
        location="",
    )
    assert assets_to_triage(db_session, scan.org_id, scan.id, model=MODEL, include_info=False) == [
        apk.id
    ]
    assert get_finding_detail(db_session, scan.org_id, debuggable.id).ai_triage_stale is True
    assert get_scan_triage(db_session, scan.org_id, scan.id).rows[0].stale is True

    # Re-triage after changing Asset.details (e.g. debug cert on next scan).
    apk.details = {
        **apk.details,
        "android": {
            **apk.details["android"],
            "signing": {
                "signed": True,
                "schemes": ["v1", "v2"],
                "certificates": [{"is_debug": True, "self_signed": True}],
            },
        },
    }
    db_session.flush()
    rebuilt = build_asset_batch(
        db_session, scan.org_id, scan.id, apk.id, model=MODEL, include_info=False
    )
    assert rebuilt is not None
    assert rebuilt.batch.binary_context is not None
    assert "debug_signed" in rebuilt.batch.binary_context.build_hints
    assert "release_signed" not in rebuilt.batch.binary_context.build_hints


def test_binary_context_extracts_ios_ipa_metadata(db_session: Session) -> None:
    scan = make_scan(db_session)
    ipa = record_asset(
        db_session,
        scan.org_id,
        AssetType.BINARY,
        "sha256:" + "2" * 64,
        source=AssetSource.USER,
    )
    ipa.details = {
        "upload": {"filename": "Shop-App.ipa", "format_hint": "zip"},
        "binary": {"format": "ipa", "slices": []},
        "ios": {
            "bundle_id": "com.acme.shop",
            "short_version": "4.2.0",
            "min_os_version": "15.0",
            "file_sharing_enabled": False,
            "ats": {
                "allows_arbitrary_loads": False,
                "exception_domains": [{"domain": "a.example"}],
            },
            "encryption": {"any_encrypted": True},
            "entitlements": {"get_task_allow": True, "aps_environment": "production"},
            "mobileprovision": {
                "profile_type": "app_store",
                "provisions_all_devices": False,
                "uuid": "secret-profile-uuid",
                "developer_certificates": [{"subject": "CN=iPhone Dist: dev@acme.example"}],
            },
            "custom_url_schemes": ["acmeshop"],
            "associated_domains": [{"host": "shop.acme.example"}],
            "frameworks": [{"name": "Alamofire"}, {"name": "FirebaseCore"}],
        },
    }
    db_session.flush()
    _observed(
        db_session,
        scan,
        ipa.id,
        rule_id="binary.ios.get_task_allow",
        title="get-task-allow enabled",
        severity=Severity.HIGH,
        location="",
    )

    planned = build_asset_batch(
        db_session, scan.org_id, scan.id, ipa.id, model=MODEL, include_info=False
    )
    assert planned is not None
    ctx = planned.batch.binary_context
    assert ctx is not None
    assert ctx.format == "ipa"
    assert ctx.platform == "ios"
    assert ctx.package_id == "com.acme.shop"
    assert ctx.version == "4.2.0"
    assert "mobile_app" in ctx.app_hints
    assert "network_facing" in ctx.app_hints
    assert "uses_firebase_or_google_client" in ctx.app_hints
    assert "app_store_profile" in ctx.build_hints
    assert "production_aps" in ctx.build_hints
    assert "fairplay_encrypted" in ctx.build_hints
    assert "secret-profile-uuid" not in repr(ctx.signing_summary)
    assert "dev@acme.example" not in repr(ctx.signing_summary)

"""Unit tests for deterministic cross-module asset-graph grouping (#111)."""

from uuid import UUID, uuid4

from attacksurf.domain.assets import AssetType, RelationKind
from attacksurf.domain.findings import Severity
from attacksurf.domain.risk_chains import (
    MAX_CANDIDATE_ASSETS,
    MAX_CANDIDATE_FINDINGS,
    MAX_IP_HUB_DEGREE,
    GraphAsset,
    GraphEdge,
    GraphFinding,
    RiskChainModule,
    finding_module,
    group_candidate_chains,
)


def _asset(
    asset_type: AssetType,
    name: str,
    *,
    asset_id: UUID | None = None,
    techs: tuple[str, ...] = (),
) -> GraphAsset:
    return GraphAsset(
        asset_id=asset_id or uuid4(),
        asset_type=asset_type,
        display_name=name,
        canonical_value=name,
        web_technologies=techs,
    )


def _finding(
    asset: GraphAsset,
    rule_id: str,
    severity: Severity = Severity.HIGH,
    *,
    priority_rank: int = 99,
    title: str = "Finding",
    finding_id: UUID | None = None,
) -> GraphFinding:
    return GraphFinding(
        finding_id=finding_id or uuid4(),
        asset_id=asset.asset_id,
        module=finding_module(rule_id, asset.asset_type),
        rule_id=rule_id,
        title=title,
        severity=severity,
        priority_rank=priority_rank,
    )


def test_repo_subdomain_url_fixture_groups_findings_and_preserves_bridge() -> None:
    repo = _asset(AssetType.REPO, "github.com/acme/api-client")
    sub = _asset(AssetType.SUBDOMAIN, "api.acme.example")
    url = _asset(AssetType.URL, "https://api.acme.example/", techs=("Jenkins 2.346",))
    leaf = _asset(AssetType.IP, "203.0.113.55")
    edges = [
        GraphEdge(repo.asset_id, sub.asset_id, RelationKind.REFERENCES),
        GraphEdge(sub.asset_id, url.asset_id, RelationKind.SERVES),
        GraphEdge(sub.asset_id, leaf.asset_id, RelationKind.RESOLVES_TO),
    ]
    f_code = _finding(repo, "code.secrets.generic_api_key", Severity.HIGH, title="API key")
    f_web = _finding(url, "web.components.known_vulnerable", Severity.CRITICAL, title="KEV CVE")

    groups = group_candidate_chains([repo, sub, url, leaf], edges, [f_code, f_web])

    assert len(groups) == 1
    group = groups[0]
    assert {a.asset_id for a in group.assets} == {repo.asset_id, sub.asset_id, url.asset_id}
    assert leaf.asset_id not in {a.asset_id for a in group.assets}
    assert {f.finding_id for f in group.findings} == {f_code.finding_id, f_web.finding_id}
    assert group.modules == (RiskChainModule.CODE, RiskChainModule.WEB)
    assert len(group.edges) == 2


def test_subdomain_of_and_cname_to_relations_are_ignored() -> None:
    root = _asset(AssetType.DOMAIN, "acme.example")
    sub1 = _asset(AssetType.SUBDOMAIN, "a.acme.example")
    sub2 = _asset(AssetType.SUBDOMAIN, "b.acme.example")
    edges = [
        GraphEdge(sub1.asset_id, root.asset_id, RelationKind.SUBDOMAIN_OF),
        GraphEdge(sub2.asset_id, root.asset_id, RelationKind.SUBDOMAIN_OF),
        GraphEdge(sub1.asset_id, sub2.asset_id, RelationKind.CNAME_TO),
    ]
    findings = [
        _finding(sub1, "dns.takeover.dangling_cname", Severity.HIGH),
        _finding(sub2, "dns.caa.missing", Severity.INFO),
    ]

    assert group_candidate_chains([root, sub1, sub2], edges, findings) == ()


def test_shared_cdn_ip_hub_does_not_collapse_unrelated_subdomains() -> None:
    cdn_ip = _asset(AssetType.IP, "198.51.100.1")
    subs = [_asset(AssetType.SUBDOMAIN, f"s{i}.acme.example") for i in range(MAX_IP_HUB_DEGREE + 2)]
    edges = [GraphEdge(sub.asset_id, cdn_ip.asset_id, RelationKind.RESOLVES_TO) for sub in subs]
    findings = [
        _finding(subs[0], "dns.takeover.dangling_cname", Severity.HIGH),
        _finding(subs[1], "dns.records.private_ip_exposed", Severity.MEDIUM),
    ]

    assert group_candidate_chains([cdn_ip, *subs], edges, findings) == ()


def test_shared_ip_with_few_hosts_bridges_findings() -> None:
    ip = _asset(AssetType.IP, "203.0.113.10")
    sub_a = _asset(AssetType.SUBDOMAIN, "api.acme.example")
    sub_b = _asset(AssetType.SUBDOMAIN, "ci.acme.example")
    repo = _asset(AssetType.REPO, "github.com/acme/api")
    url = _asset(AssetType.URL, "https://ci.acme.example/")
    edges = [
        GraphEdge(repo.asset_id, sub_a.asset_id, RelationKind.REFERENCES),
        GraphEdge(sub_a.asset_id, ip.asset_id, RelationKind.RESOLVES_TO),
        GraphEdge(sub_b.asset_id, ip.asset_id, RelationKind.RESOLVES_TO),
        GraphEdge(sub_b.asset_id, url.asset_id, RelationKind.SERVES),
    ]
    f1 = _finding(repo, "code.secrets.private_key", Severity.CRITICAL)
    f2 = _finding(url, "web.components.known_vulnerable", Severity.CRITICAL)

    groups = group_candidate_chains([repo, sub_a, ip, sub_b, url], edges, [f1, f2])

    assert len(groups) == 1
    assert ip.asset_id in {a.asset_id for a in groups[0].assets}
    assert groups[0].modules == (RiskChainModule.CODE, RiskChainModule.WEB)


def test_single_asset_findings_do_not_form_candidate_group() -> None:
    url = _asset(AssetType.URL, "https://ci.acme.example/")
    sub = _asset(AssetType.SUBDOMAIN, "ci.acme.example")
    edges = [GraphEdge(sub.asset_id, url.asset_id, RelationKind.SERVES)]
    findings = [
        _finding(url, "web.components.known_vulnerable", Severity.CRITICAL),
        _finding(url, "web.exposure.admin_panel", Severity.MEDIUM),
    ]

    assert group_candidate_chains([sub, url], edges, findings) == ()


def test_multi_module_component_ranks_ahead_of_same_module_component() -> None:
    # Same-module critical component (web + web)
    sub1 = _asset(AssetType.SUBDOMAIN, "a.acme.example")
    url1 = _asset(AssetType.URL, "https://a.acme.example/")
    url2 = _asset(AssetType.URL, "https://a.acme.example/admin")
    # Multi-module high component (code + web)
    repo = _asset(AssetType.REPO, "github.com/acme/app")
    sub2 = _asset(AssetType.SUBDOMAIN, "b.acme.example")
    url3 = _asset(AssetType.URL, "https://b.acme.example/")

    edges = [
        GraphEdge(sub1.asset_id, url1.asset_id, RelationKind.SERVES),
        GraphEdge(sub1.asset_id, url2.asset_id, RelationKind.SERVES),
        GraphEdge(repo.asset_id, sub2.asset_id, RelationKind.REFERENCES),
        GraphEdge(sub2.asset_id, url3.asset_id, RelationKind.SERVES),
    ]
    findings = [
        _finding(url1, "web.components.known_vulnerable", Severity.CRITICAL, priority_rank=0),
        _finding(url2, "web.exposure.admin_panel", Severity.CRITICAL, priority_rank=0),
        _finding(repo, "code.secrets.generic_api_key", Severity.HIGH, priority_rank=1),
        _finding(url3, "web.headers.csp_missing", Severity.LOW, priority_rank=3),
    ]

    groups = group_candidate_chains([sub1, url1, url2, repo, sub2, url3], edges, findings)

    assert len(groups) == 2
    assert groups[0].modules == (RiskChainModule.CODE, RiskChainModule.WEB)
    assert groups[1].modules == (RiskChainModule.WEB,)


def test_module_balanced_selection_prevents_noisy_asset_starvation() -> None:
    repo = _asset(AssetType.REPO, "github.com/acme/noisy")
    url = _asset(AssetType.URL, "https://api.acme.example/")
    edges = [GraphEdge(repo.asset_id, url.asset_id, RelationKind.REFERENCES)]
    noisy = [
        _finding(repo, "code.secrets.generic_api_key", Severity.CRITICAL, title=f"Secret {i}")
        for i in range(MAX_CANDIDATE_FINDINGS + 5)
    ]
    web_finding = _finding(url, "web.headers.hsts_missing", Severity.LOW, title="Missing HSTS")

    groups = group_candidate_chains([repo, url], edges, [*noisy, web_finding])

    assert len(groups) == 1
    assert len(groups[0].findings) == MAX_CANDIDATE_FINDINGS
    assert web_finding.finding_id in {f.finding_id for f in groups[0].findings}
    assert groups[0].modules == (RiskChainModule.CODE, RiskChainModule.WEB)


def test_large_chain_is_capped_at_max_candidate_assets_keeping_bridges() -> None:
    nodes = [_asset(AssetType.SUBDOMAIN, f"n{i:02d}.acme.example") for i in range(25)]
    edges = [
        GraphEdge(nodes[i].asset_id, nodes[i + 1].asset_id, RelationKind.REFERENCES)
        for i in range(24)
    ]
    f1 = _finding(nodes[0], "code.secrets.generic_api_key", Severity.HIGH)
    f2 = _finding(nodes[5], "web.components.known_vulnerable", Severity.CRITICAL)
    f3 = _finding(nodes[24], "binary.secrets.generic_api_key", Severity.LOW)

    groups = group_candidate_chains(nodes, edges, [f1, f2, f3])

    assert len(groups) == 1
    assert len(groups[0].assets) <= MAX_CANDIDATE_ASSETS
    assert {f.finding_id for f in groups[0].findings} >= {f1.finding_id, f2.finding_id}


def test_finding_module_classification_and_fallbacks() -> None:
    assert finding_module("code.secrets.aws_access_key", AssetType.REPO) is RiskChainModule.CODE
    assert finding_module("binary.ios.ats_disabled", AssetType.BINARY) is RiskChainModule.BINARY
    assert finding_module("web.headers.csp_missing", AssetType.URL) is RiskChainModule.WEB
    assert finding_module("dns.email.dmarc_missing", AssetType.DOMAIN) is RiskChainModule.DNS
    assert finding_module("custom.rule", AssetType.REPO) is RiskChainModule.CODE
    assert finding_module("custom.rule", AssetType.BINARY) is RiskChainModule.BINARY
    assert finding_module("custom.rule", AssetType.URL) is RiskChainModule.WEB
    assert finding_module("custom.rule", AssetType.IP) is RiskChainModule.DNS


def test_long_path_exceeding_asset_cap_with_early_sorting_endpoints_is_discarded() -> None:
    start = _asset(AssetType.SUBDOMAIN, "a-start.acme.example")
    end = _asset(AssetType.SUBDOMAIN, "b-end.acme.example")
    intermediates = [_asset(AssetType.SUBDOMAIN, f"z{i:02d}.acme.example") for i in range(18)]
    nodes = [start, *intermediates, end]
    edges = [
        GraphEdge(nodes[i].asset_id, nodes[i + 1].asset_id, RelationKind.REFERENCES)
        for i in range(len(nodes) - 1)
    ]
    findings = [
        _finding(start, "code.secrets.generic_api_key", Severity.HIGH),
        _finding(end, "web.components.known_vulnerable", Severity.CRITICAL),
    ]

    assert group_candidate_chains(nodes, edges, findings) == ()


def test_asset_cap_selects_connected_closer_pair_when_top_seed_is_too_far() -> None:
    nodes = [_asset(AssetType.SUBDOMAIN, f"n{i:02d}.acme.example") for i in range(25)]
    edges = [
        GraphEdge(nodes[i].asset_id, nodes[i + 1].asset_id, RelationKind.REFERENCES)
        for i in range(24)
    ]
    top = _finding(nodes[0], "web.components.known_vulnerable", Severity.CRITICAL, priority_rank=0)
    near_a = _finding(nodes[22], "code.secrets.generic_api_key", Severity.HIGH, priority_rank=2)
    near_b = _finding(nodes[24], "binary.secrets.generic_api_key", Severity.MEDIUM, priority_rank=3)

    groups = group_candidate_chains(nodes, edges, [top, near_a, near_b])

    assert len(groups) == 1
    group = groups[0]
    assert {a.asset_id for a in group.assets} == {
        nodes[22].asset_id,
        nodes[23].asset_id,
        nodes[24].asset_id,
    }
    assert len(group.edges) == 2
    assert {f.finding_id for f in group.findings} == {near_a.finding_id, near_b.finding_id}


def test_asset_cap_skips_distant_second_seed_to_connect_closer_third_seed() -> None:
    nodes = [_asset(AssetType.SUBDOMAIN, f"n{i:02d}.acme.example") for i in range(25)]
    edges = [
        GraphEdge(nodes[i].asset_id, nodes[i + 1].asset_id, RelationKind.REFERENCES)
        for i in range(24)
    ]
    f1 = _finding(nodes[0], "web.components.known_vulnerable", Severity.CRITICAL, priority_rank=0)
    f2 = _finding(nodes[24], "code.secrets.generic_api_key", Severity.HIGH, priority_rank=1)
    f3 = _finding(nodes[3], "binary.secrets.generic_api_key", Severity.LOW, priority_rank=2)

    groups = group_candidate_chains(nodes, edges, [f1, f2, f3])

    assert len(groups) == 1
    group = groups[0]
    assert {a.asset_id for a in group.assets} == {nodes[i].asset_id for i in range(4)}
    assert len(group.edges) == 3
    assert {f.finding_id for f in group.findings} == {f1.finding_id, f3.finding_id}

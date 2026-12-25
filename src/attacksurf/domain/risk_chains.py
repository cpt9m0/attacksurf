"""Deterministic cross-module asset-graph grouping for risk chains (#111).

Pure Python: no Flask, SQLAlchemy, AI, or infra imports. Groups active findings connected
through `references`, `serves`, and `resolves_to` relations while pruning dead-end leaves,
protecting against shared CDN/proxy IP supernodes, and keeping candidate payloads bounded
and module-balanced.
"""

from collections import defaultdict, deque
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

from attacksurf.domain.assets import AssetType, RelationKind
from attacksurf.domain.findings import SEVERITY_RANK, Severity

CHAIN_RELATION_KINDS = frozenset(
    {
        RelationKind.REFERENCES,
        RelationKind.SERVES,
        RelationKind.RESOLVES_TO,
    }
)
MAX_IP_HUB_DEGREE = 20
MAX_CHAIN_CANDIDATES = 10
MAX_CANDIDATE_ASSETS = 15
MAX_CANDIDATE_FINDINGS = 10
MAX_ORG_CHAIN_ASSETS = 60
MAX_ORG_CHAIN_FINDINGS = 40
MIN_COMPONENT_FINDINGS = 2
MIN_COMPONENT_FINDING_ASSETS = 2


class RiskChainModule(StrEnum):
    """Module classification used for cross-module grouping and ranking."""

    CODE = "code"
    BINARY = "binary"
    DNS = "dns"
    WEB = "web"


MODULE_ORDER: tuple[RiskChainModule, ...] = (
    RiskChainModule.CODE,
    RiskChainModule.BINARY,
    RiskChainModule.DNS,
    RiskChainModule.WEB,
)
_MODULE_RANK = {module: index for index, module in enumerate(MODULE_ORDER)}


_RULE_PREFIX_MODULES: tuple[tuple[str, RiskChainModule], ...] = (
    ("code.", RiskChainModule.CODE),
    ("binary.", RiskChainModule.BINARY),
    ("web.", RiskChainModule.WEB),
    ("dns.", RiskChainModule.DNS),
)
_ASSET_TYPE_MODULES: dict[AssetType, RiskChainModule] = {
    AssetType.REPO: RiskChainModule.CODE,
    AssetType.BINARY: RiskChainModule.BINARY,
    AssetType.URL: RiskChainModule.WEB,
}


def finding_module(rule_id: str, asset_type: AssetType) -> RiskChainModule:
    """Classify a finding into its owning scanning module."""
    for prefix, module in _RULE_PREFIX_MODULES:
        if rule_id.startswith(prefix):
            return module
    return _ASSET_TYPE_MODULES.get(asset_type, RiskChainModule.DNS)


def ordered_modules(modules: Sequence[RiskChainModule]) -> tuple[RiskChainModule, ...]:
    """Return distinct modules in canonical display order (`code`, `binary`, `dns`, `web`)."""
    unique = set(modules)
    return tuple(sorted(unique, key=_MODULE_RANK.__getitem__))


@dataclass(frozen=True)
class GraphAsset:
    """Active asset node participating in deterministic risk-chain grouping."""

    asset_id: UUID
    asset_type: AssetType
    display_name: str
    canonical_value: str
    web_technologies: tuple[str, ...] = ()


@dataclass(frozen=True)
class GraphEdge:
    """Directed relation edge between two active assets."""

    from_asset_id: UUID
    to_asset_id: UUID
    kind: RelationKind


@dataclass(frozen=True)
class GraphFinding:
    """Active, non-suppressed finding attached to an asset node."""

    finding_id: UUID
    asset_id: UUID
    module: RiskChainModule
    rule_id: str
    title: str
    severity: Severity
    location: str = ""
    priority_rank: int = 99
    adjusted_severity: Severity | None = None
    false_positive_likelihood: str | None = None
    rationale: str = ""
    likely_test_or_example: bool | None = None
    dev_dependency_only: bool | None = None


@dataclass(frozen=True)
class CandidateChainGroup:
    """One bounded connected component containing findings across multiple assets."""

    assets: tuple[GraphAsset, ...]
    edges: tuple[GraphEdge, ...]
    findings: tuple[GraphFinding, ...]
    modules: tuple[RiskChainModule, ...]


def _finding_sort_key(finding: GraphFinding) -> tuple[int, int, int, str, UUID]:
    effective = finding.adjusted_severity or finding.severity
    return (
        finding.priority_rank,
        -SEVERITY_RANK[effective],
        -SEVERITY_RANK[finding.severity],
        finding.title,
        finding.finding_id,
    )


def _asset_sort_key(asset: GraphAsset) -> tuple[str, str, UUID]:
    return (asset.asset_type.value, asset.canonical_value, asset.asset_id)


def _filter_edges(
    assets_by_id: dict[UUID, GraphAsset],
    edges: Sequence[GraphEdge],
) -> list[GraphEdge]:
    seen: set[tuple[UUID, UUID, RelationKind]] = set()
    kept: list[GraphEdge] = []
    for edge in edges:
        if edge.kind not in CHAIN_RELATION_KINDS:
            continue
        if edge.from_asset_id == edge.to_asset_id:
            continue
        if edge.from_asset_id not in assets_by_id or edge.to_asset_id not in assets_by_id:
            continue
        key = (edge.from_asset_id, edge.to_asset_id, edge.kind)
        if key in seen:
            continue
        seen.add(key)
        kept.append(edge)
    return kept


def _find_ip_hubs(
    assets_by_id: dict[UUID, GraphAsset],
    edges: Sequence[GraphEdge],
    findings_by_asset: dict[UUID, list[GraphFinding]],
) -> set[UUID]:
    """Identify shared CDN/proxy IP nodes that should not bridge unrelated hosts."""
    resolve_degree: defaultdict[UUID, int] = defaultdict(int)
    for edge in edges:
        if edge.kind is not RelationKind.RESOLVES_TO:
            continue
        if assets_by_id[edge.from_asset_id].asset_type is AssetType.IP:
            resolve_degree[edge.from_asset_id] += 1
        if assets_by_id[edge.to_asset_id].asset_type is AssetType.IP:
            resolve_degree[edge.to_asset_id] += 1
    return {
        asset_id
        for asset_id, degree in resolve_degree.items()
        if degree > MAX_IP_HUB_DEGREE and not findings_by_asset.get(asset_id)
    }


def _connected_components(
    nodes: set[UUID],
    adjacency: dict[UUID, set[UUID]],
) -> list[set[UUID]]:
    visited: set[UUID] = set()
    components: list[set[UUID]] = []
    for start in sorted(nodes):
        if start in visited:
            continue
        comp: set[UUID] = set()
        queue: deque[UUID] = deque([start])
        visited.add(start)
        while queue:
            current = queue.popleft()
            comp.add(current)
            for neighbor in sorted(adjacency.get(current, ())):
                if neighbor in nodes and neighbor not in visited:
                    visited.add(neighbor)
                    queue.append(neighbor)
        components.append(comp)
    return components


def _prune_leaves(
    comp_nodes: set[UUID],
    adjacency: dict[UUID, set[UUID]],
    finding_asset_ids: set[UUID],
) -> set[UUID]:
    """Iteratively remove degree-<=1 nodes that have no findings, keeping bridge nodes."""
    kept = set(comp_nodes)
    local_adj: dict[UUID, set[UUID]] = {node: set(adjacency.get(node, ())) & kept for node in kept}
    queue: deque[UUID] = deque(
        sorted(node for node in kept if node not in finding_asset_ids and len(local_adj[node]) <= 1)
    )
    while queue:
        node = queue.popleft()
        if node not in kept or node in finding_asset_ids or len(local_adj[node]) > 1:
            continue
        neighbors = list(local_adj[node])
        kept.remove(node)
        del local_adj[node]
        for neighbor in neighbors:
            if neighbor not in local_adj:
                continue
            local_adj[neighbor].discard(node)
            if neighbor not in finding_asset_ids and len(local_adj[neighbor]) <= 1:
                queue.append(neighbor)
    return kept


def _select_balanced_findings(findings: Sequence[GraphFinding]) -> list[GraphFinding]:
    """Pick up to `MAX_CANDIDATE_FINDINGS` findings using module/asset round-robin first."""
    if len(findings) <= MAX_CANDIDATE_FINDINGS:
        return sorted(findings, key=_finding_sort_key)

    by_module: dict[RiskChainModule, dict[UUID, deque[GraphFinding]]] = {}
    for finding in sorted(findings, key=_finding_sort_key):
        by_module.setdefault(finding.module, {}).setdefault(finding.asset_id, deque()).append(
            finding
        )

    module_queues: dict[RiskChainModule, deque[deque[GraphFinding]]] = {}
    for module in ordered_modules(list(by_module)):
        asset_buckets = sorted(
            by_module[module].values(),
            key=lambda bucket: _finding_sort_key(bucket[0]),
        )
        module_queues[module] = deque(asset_buckets)

    selected: list[GraphFinding] = []
    seen_ids: set[UUID] = set()
    active_modules = deque(module_queues.keys())
    while active_modules and len(selected) < MAX_CANDIDATE_FINDINGS:
        module = active_modules.popleft()
        asset_q = module_queues[module]
        if not asset_q:
            continue
        bucket = asset_q.popleft()
        item = bucket.popleft()
        if item.finding_id not in seen_ids:
            seen_ids.add(item.finding_id)
            selected.append(item)
        if bucket:
            asset_q.append(bucket)
        if asset_q:
            active_modules.append(module)

    return sorted(selected, key=_finding_sort_key)


def _shortest_path(
    start: UUID,
    targets: set[UUID],
    kept_nodes: set[UUID],
    adjacency: dict[UUID, set[UUID]],
) -> list[UUID]:
    """Return shortest path (including endpoints) from `start` to the nearest node in `targets`."""
    queue: deque[UUID] = deque([start])
    parent: dict[UUID, UUID | None] = {start: None}
    while queue:
        current = queue.popleft()
        if current in targets and current != start:
            path: list[UUID] = []
            node: UUID | None = current
            while node is not None:
                path.append(node)
                node = parent[node]
            path.reverse()
            return path
        for neighbor in sorted(adjacency.get(current, ())):
            if neighbor in kept_nodes and neighbor not in parent:
                parent[neighbor] = current
                queue.append(neighbor)
    return [start]


def _rank_finding_asset_seeds(selected_findings: Sequence[GraphFinding]) -> list[UUID]:
    """Order finding-bearing assets by best finding rank, placing one asset per module first."""
    best_by_asset: dict[UUID, GraphFinding] = {}
    for finding in selected_findings:
        if finding.asset_id not in best_by_asset:
            best_by_asset[finding.asset_id] = finding
    ranked = sorted(best_by_asset.values(), key=_finding_sort_key)
    seeds: list[UUID] = []
    seen_modules: set[RiskChainModule] = set()
    for finding in ranked:
        if finding.module not in seen_modules and finding.asset_id not in seeds:
            seeds.append(finding.asset_id)
            seen_modules.add(finding.module)
    for finding in ranked:
        if finding.asset_id not in seeds:
            seeds.append(finding.asset_id)
    return seeds


def _select_bounded_assets(
    kept_nodes: set[UUID],
    adjacency: dict[UUID, set[UUID]],
    selected_findings: Sequence[GraphFinding],
) -> tuple[set[UUID], list[GraphFinding]]:
    """Keep up to `MAX_CANDIDATE_ASSETS` connected nodes bridging finding-bearing nodes."""
    if len(kept_nodes) <= MAX_CANDIDATE_ASSETS:
        return set(kept_nodes), list(selected_findings)

    chosen_seeds = _rank_finding_asset_seeds(selected_findings)
    for root_seed in chosen_seeds:
        selected_assets: set[UUID] = {root_seed}
        for seed in chosen_seeds:
            if seed in selected_assets:
                continue
            if len(selected_assets) >= MAX_CANDIDATE_ASSETS:
                break
            path = _shortest_path(seed, selected_assets, kept_nodes, adjacency)
            if len(path) < 2 or path[-1] not in selected_assets:  # noqa: PLR2004
                continue
            new_nodes = [node for node in path if node not in selected_assets]
            if len(selected_assets) + len(new_nodes) <= MAX_CANDIDATE_ASSETS:
                selected_assets.update(new_nodes)
        kept_findings = [f for f in selected_findings if f.asset_id in selected_assets]
        if (
            len(kept_findings) >= MIN_COMPONENT_FINDINGS
            and len({f.asset_id for f in kept_findings}) >= MIN_COMPONENT_FINDING_ASSETS
        ):
            return selected_assets, kept_findings
    return set(), []


def _group_rank_key(
    group: CandidateChainGroup,
) -> tuple[bool, int, int, int, int, int, str, UUID]:
    best = min(group.findings, key=_finding_sort_key)
    best_effective = best.adjusted_severity or best.severity
    distinct_assets = len({f.asset_id for f in group.findings})
    first_asset = group.assets[0]
    return (
        len(group.modules) < 2,  # noqa: PLR2004
        -len(group.modules),
        best.priority_rank,
        -SEVERITY_RANK[best_effective],
        -distinct_assets,
        -len(group.findings),
        first_asset.canonical_value,
        first_asset.asset_id,
    )


def _build_candidate_group(
    component: set[UUID],
    adjacency: dict[UUID, set[UUID]],
    traversal_edges: Sequence[GraphEdge],
    findings_by_asset: dict[UUID, list[GraphFinding]],
    assets_by_id: dict[UUID, GraphAsset],
) -> CandidateChainGroup | None:
    comp_finding_assets = {aid for aid in component if findings_by_asset.get(aid)}
    if len(comp_finding_assets) < MIN_COMPONENT_FINDING_ASSETS:
        return None
    comp_findings = [f for aid in comp_finding_assets for f in findings_by_asset[aid]]
    if len(comp_findings) < MIN_COMPONENT_FINDINGS:
        return None

    pruned_nodes = _prune_leaves(component, adjacency, comp_finding_assets)
    selected_findings = _select_balanced_findings(comp_findings)
    selected_assets, final_findings = _select_bounded_assets(
        pruned_nodes, adjacency, selected_findings
    )
    if (
        len(final_findings) < MIN_COMPONENT_FINDINGS
        or len({f.asset_id for f in final_findings}) < MIN_COMPONENT_FINDING_ASSETS
    ):
        return None

    final_assets = _prune_leaves(selected_assets, adjacency, {f.asset_id for f in final_findings})
    if len(final_assets) < MIN_COMPONENT_FINDING_ASSETS:
        return None

    group_edges = tuple(
        sorted(
            (
                edge
                for edge in traversal_edges
                if edge.from_asset_id in final_assets and edge.to_asset_id in final_assets
            ),
            key=lambda e: (e.from_asset_id, e.to_asset_id, e.kind.value),
        )
    )
    final_adj: defaultdict[UUID, set[UUID]] = defaultdict(set)
    for edge in group_edges:
        final_adj[edge.from_asset_id].add(edge.to_asset_id)
        final_adj[edge.to_asset_id].add(edge.from_asset_id)
    if len(_connected_components(final_assets, final_adj)) != 1:
        return None
    group_assets = tuple(sorted((assets_by_id[aid] for aid in final_assets), key=_asset_sort_key))
    group_findings = tuple(sorted(final_findings, key=_finding_sort_key))
    return CandidateChainGroup(
        assets=group_assets,
        edges=group_edges,
        findings=group_findings,
        modules=ordered_modules([f.module for f in group_findings]),
    )


def group_candidate_chains(
    assets: Sequence[GraphAsset],
    edges: Sequence[GraphEdge],
    findings: Sequence[GraphFinding],
) -> tuple[CandidateChainGroup, ...]:
    """Deterministically group connected findings across `references`/`serves`/`resolves_to`."""
    assets_by_id = {asset.asset_id: asset for asset in assets}
    if not assets_by_id or not findings:
        return ()

    findings_by_asset: defaultdict[UUID, list[GraphFinding]] = defaultdict(list)
    for finding in findings:
        if finding.asset_id in assets_by_id:
            findings_by_asset[finding.asset_id].append(finding)
    if len(findings_by_asset) < MIN_COMPONENT_FINDING_ASSETS:
        return ()

    valid_edges = _filter_edges(assets_by_id, edges)
    if not valid_edges:
        return ()

    ip_hubs = _find_ip_hubs(assets_by_id, valid_edges, findings_by_asset)
    traversal_edges = [
        edge
        for edge in valid_edges
        if edge.from_asset_id not in ip_hubs and edge.to_asset_id not in ip_hubs
    ]
    adjacency: defaultdict[UUID, set[UUID]] = defaultdict(set)
    active_nodes: set[UUID] = set()
    for edge in traversal_edges:
        adjacency[edge.from_asset_id].add(edge.to_asset_id)
        adjacency[edge.to_asset_id].add(edge.from_asset_id)
        active_nodes.add(edge.from_asset_id)
        active_nodes.add(edge.to_asset_id)

    candidates = [
        group
        for component in _connected_components(active_nodes, adjacency)
        if (
            group := _build_candidate_group(
                component, adjacency, traversal_edges, findings_by_asset, assets_by_id
            )
        )
        is not None
    ]
    candidates.sort(key=_group_rank_key)

    selected_groups: list[CandidateChainGroup] = []
    used_assets = 0
    used_findings = 0
    for group in candidates:
        if len(selected_groups) >= MAX_CHAIN_CANDIDATES:
            break
        if (
            used_assets + len(group.assets) > MAX_ORG_CHAIN_ASSETS
            or used_findings + len(group.findings) > MAX_ORG_CHAIN_FINDINGS
        ):
            continue
        selected_groups.append(group)
        used_assets += len(group.assets)
        used_findings += len(group.findings)
    return tuple(selected_groups)

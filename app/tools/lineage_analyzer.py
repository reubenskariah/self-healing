"""Deterministic upstream/downstream lineage and blast-radius analyzer (no LLM guessing)."""
from __future__ import annotations

from collections import deque

from app.schemas.bundle import LineageGraph
from app.schemas.package import BlastRadiusReport


def _bfs(adj: dict[str, list[str]], start: str) -> dict[str, int]:
    """Return shortest-hop distances from start to all reachable nodes."""
    distances: dict[str, int] = {start: 0}
    q: deque[str] = deque([start])
    while q:
        cur = q.popleft()
        for nxt in adj.get(cur, []):
            if nxt not in distances:
                distances[nxt] = distances[cur] + 1
                q.append(nxt)
    return distances


def analyze_blast_radius(
    lineage: LineageGraph,
    root_cause_component: str,
    symptom_component: str,
    alias_to_node: dict[str, str] | None = None,
) -> BlastRadiusReport:
    """Compute exact blast radius, impacted SLAs/dashboards, and hops from root cause to symptom."""
    node_map = {n.id: n for n in lineage.nodes}
    down_adj: dict[str, list[str]] = {}
    up_adj: dict[str, list[str]] = {}
    for e in lineage.edges:
        down_adj.setdefault(e.source, []).append(e.target)
        up_adj.setdefault(e.target, []).append(e.source)

    alias_lower = {k.lower(): v for k, v in (alias_to_node or {}).items() if v in node_map}

    # Resolve partial names or repo/file/config aliases cleanly to a real lineage node ID.
    def resolve(comp: str) -> str:
        if not comp:
            return ""
        if comp in node_map:
            return comp
        comp_l = comp.lower().strip()
        if comp_l in alias_lower:
            return alias_lower[comp_l]
        for nid in node_map:
            if comp_l in nid.lower() or nid.lower() in comp_l:
                return nid
        for alias, target_nid in alias_lower.items():
            if comp_l in alias or alias in comp_l:
                return target_nid
        # Last-resort token overlap (e.g. "models/staging/stg_orders.sql" -> "stg_orders")
        comp_tokens = {t for t in comp_l.replace("/", " ").replace(".", " ").replace("-", "_").split() if len(t) >= 3}
        best_nid = ""
        best_overlap = 0
        for nid in node_map:
            nid_l = nid.lower()
            overlap = sum(1 for t in comp_tokens if t in nid_l or nid_l in t)
            if overlap > best_overlap:
                best_overlap = overlap
                best_nid = nid
        return best_nid or comp

    root_id = resolve(root_cause_component)
    symp_id = resolve(symptom_component)

    down_dist = _bfs(down_adj, root_id) if root_id else {}
    up_dist = _bfs(up_adj, root_id) if root_id else {}

    downstream = sorted([k for k in down_dist if k != root_id])
    upstream = sorted([k for k in up_dist if k != root_id])

    hops = down_dist.get(symp_id) if symp_id in down_dist else None
    if hops is None and symp_id and root_id == symp_id:
        hops = 0

    impacted_slas: list[str] = []
    impacted_dashboards: list[str] = []
    tier1_risk: list[str] = []

    affected_set = set(downstream) | ({root_id} if root_id else set())
    for nid in sorted(affected_set):
        node = node_map.get(nid)
        if not node:
            continue
        if node.sla_minutes is not None:
            impacted_slas.append(f"{node.id} (SLA {node.sla_minutes}m)")
        if node.type.lower() in {"dashboard", "report", "bi"}:
            impacted_dashboards.append(node.id)
        if node.business_criticality == "tier1":
            tier1_risk.append(node.id)

    # Build graph nodes annotated with visualization roles.
    vis_nodes = []
    for n in lineage.nodes:
        role = "context"
        if n.id == root_id and n.id == symp_id:
            role = "root_and_symptom"
        elif n.id == root_id:
            role = "root_cause"
        elif n.id == symp_id:
            role = "symptom"
        elif n.id in down_dist:
            role = "downstream_impact"
        elif n.id in up_dist:
            role = "upstream_context"
        vis_nodes.append(
            {
                "id": n.id,
                "type": n.type,
                "owner": n.owner,
                "sla_minutes": n.sla_minutes,
                "criticality": n.business_criticality,
                "role": role,
                "hop_from_root": down_dist.get(n.id),
            }
        )

    vis_edges = [
        {
            "source": e.source,
            "target": e.target,
            "relation": e.relation,
            "impacted": e.source in affected_set and e.target in affected_set,
        }
        for e in lineage.edges
    ]

    return BlastRadiusReport(
        symptom_component=symp_id or symptom_component,
        root_cause_component=root_id or root_cause_component,
        hops_from_root_to_symptom=hops,
        upstream_components=upstream,
        downstream_components=downstream,
        impacted_slas=impacted_slas,
        impacted_dashboards=impacted_dashboards,
        tier1_assets_at_risk=tier1_risk,
        nodes=vis_nodes,
        edges=vis_edges,
    )

"""Independent, hand-calculated tests for dependency intelligence."""

from __future__ import annotations

import math
from datetime import datetime, timezone

import pytest

from stratum_risk.intelligence import (
    analyze_snapshot,
    build_root_graphs,
    compute_blast_radius,
    deterministic_json,
    reverse_reachability,
)
from stratum_risk.models import DependencyEdge, PackageNode, canonical_package_id


NOW = datetime(2025, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


def pid(name: str, version: str = "1.0.0") -> str:
    return canonical_package_id(name, version)


def node(
    name: str,
    *,
    version: str = "1.0.0",
    roots: tuple[str, ...],
    root_status: str | None = None,
) -> PackageNode:
    entity_id = pid(name, version)
    kwargs = {}
    if root_status is not None:
        kwargs["dependency_resolution_status"] = root_status
    return PackageNode(
        id=entity_id,
        canonical_name=name,
        version=version,
        observed_in_roots=list(roots),
        depth_by_root={root: None for root in roots},
        **kwargs,
    )


def edge(root: str, source: str, target: str, index: int) -> DependencyEdge:
    return DependencyEdge(
        edge_id=f"edge-{index}",
        root_id=root,
        source_id=source,
        target_id=target,
        from_node_index=index,
        to_node_index=index + 1,
        evidence_url=f"https://evidence.test/{root}",
        evidence_sha256=f"sha-{root}",
        observed_at=NOW,
    )


def by_id(result):
    return {package.entity_id: package for package in result.packages}


def test_chain_counts_depth_weight_and_normalization() -> None:
    root = pid("a")
    nodes = [
        node("a", roots=(root,), root_status="ok"),
        node("b", roots=(root,)),
        node("c", roots=(root,)),
    ]
    edges = [edge(root, pid("a"), pid("b"), 0), edge(root, pid("b"), pid("c"), 1)]

    result = analyze_snapshot(nodes, edges, "chain", computed_at=NOW)
    packages = by_id(result)
    c = packages[pid("c")]
    b = packages[pid("b")]

    assert c.direct_dependent_count == 1
    assert c.indirect_only_dependent_count == 1
    assert c.unique_total_dependent_count == 2
    assert c.depth_breakdown == {"1": 1, "2": 1}
    assert c.weighted_dependent_count == 1.5  # 1 + 0.5
    assert c.normalized_criticality == 1.0
    assert b.weighted_dependent_count == 1.0
    assert b.normalized_criticality == pytest.approx(math.log1p(1.0) / math.log1p(1.5))
    assert packages[pid("a")].normalized_criticality == 0.0


def test_diamond_deduplicates_identity_and_retains_both_shortest_paths() -> None:
    root = pid("a")
    names = ("a", "b", "c", "d")
    nodes = [node(name, roots=(root,), root_status="ok" if name == "a" else None) for name in names]
    edges = [
        edge(root, pid("a"), pid("b"), 0),
        edge(root, pid("a"), pid("c"), 1),
        edge(root, pid("b"), pid("d"), 2),
        edge(root, pid("c"), pid("d"), 3),
    ]

    blast = compute_blast_radius(nodes, edges, pid("d"))
    affected = {item.entity_id: item for item in blast.affected_identities}
    assert blast.unique_total_dependent_count == 3
    assert blast.direct_dependent_count == 2
    assert blast.indirect_only_dependent_count == 1
    assert blast.weighted_dependent_count == 2.5
    assert affected[pid("a")].minimum_depth == 2
    assert {tuple(path.package_ids) for path in affected[pid("a")].paths} == {
        (pid("a"), pid("b"), pid("d")),
        (pid("a"), pid("c"), pid("d")),
    }


def test_cycle_uses_shortest_distances_and_excludes_target_from_dependents() -> None:
    root = pid("a")
    nodes = [
        node("a", roots=(root,), root_status="ok"),
        node("b", roots=(root,)),
        node("c", roots=(root,)),
    ]
    edges = [
        edge(root, pid("a"), pid("b"), 0),
        edge(root, pid("b"), pid("c"), 1),
        edge(root, pid("c"), pid("a"), 2),
    ]
    graph = build_root_graphs(nodes, edges)[root]

    assert reverse_reachability(graph, pid("c")) == {pid("b"): 1, pid("a"): 2}
    blast = compute_blast_radius(nodes, edges, pid("c"))
    assert [item.entity_id for item in blast.affected_identities] == [pid("b"), pid("a")]


def test_versions_scoped_names_and_root_contexts_never_form_synthetic_paths() -> None:
    root_one = pid("root-one")
    root_two = pid("root-two")
    shared = pid("@scope/consumer")
    lib_v1 = pid("@scope/lib", "1.0.0")
    lib_v2 = pid("@scope/lib", "2.0.0")
    nodes = [
        node("root-one", roots=(root_one,), root_status="ok"),
        node("root-two", roots=(root_two,), root_status="partial"),
        node("@scope/consumer", roots=(root_one, root_two)),
        node("@scope/lib", version="1.0.0", roots=(root_one,)),
        node("@scope/lib", version="2.0.0", roots=(root_two,)),
    ]
    edges = [
        edge(root_one, root_one, shared, 0),
        edge(root_two, shared, lib_v2, 1),
        edge(root_one, shared, lib_v1, 2),
    ]

    v2 = compute_blast_radius(nodes, edges, lib_v2)
    assert [item.entity_id for item in v2.affected_identities] == [shared]
    assert root_one not in {item.entity_id for item in v2.affected_identities}
    assert compute_blast_radius(nodes, edges, lib_v1).unique_total_dependent_count == 2


def test_identity_seen_at_multiple_depths_is_counted_once_at_minimum_depth() -> None:
    root_one = pid("r1")
    root_two = pid("r2")
    consumer = pid("consumer")
    bridge = pid("bridge")
    target = pid("target")
    nodes = [
        node("r1", roots=(root_one,), root_status="ok"),
        node("r2", roots=(root_two,), root_status="ok"),
        node("consumer", roots=(root_one, root_two)),
        node("bridge", roots=(root_one,)),
        node("target", roots=(root_one, root_two)),
    ]
    edges = [
        edge(root_one, consumer, bridge, 0),
        edge(root_one, bridge, target, 1),
        edge(root_two, consumer, target, 2),
    ]

    blast = compute_blast_radius(nodes, edges, target)
    affected = {item.entity_id: item for item in blast.affected_identities}
    assert affected[consumer].minimum_depth == 1
    assert affected[consumer].direct is True
    assert affected[consumer].observed_in_root_ids == [root_one, root_two]
    assert blast.depth_breakdown == {"1": 2}


def test_empty_isolated_all_zero_and_partial_scope_contracts() -> None:
    empty = analyze_snapshot([], [], "empty", computed_at=NOW)
    assert empty.packages == []
    assert empty.normalization_d_max == 0.0
    assert empty.all_zero_normalization is True

    root = pid("isolated")
    isolated = node("isolated", roots=(root,), root_status="partial")
    result = analyze_snapshot([isolated], [], "partial", computed_at=NOW)
    package = result.packages[0]
    assert package.normalized_criticality == 0.0
    assert package.blast_radius.actual_failure_observed is False
    assert package.blast_radius.exposure_only is True
    assert {warning.code for warning in package.blast_radius.scope_warnings} >= {
        "INCOMPLETE_ROOT_GRAPH_SCOPE",
        "ECOSYSTEM_UPPER_BOUND_UNKNOWN",
    }
    for record in result.metric_records:
        assert record.value_low == record.value_high
        assert record.ecosystem_wide_upper_bound is None
        assert "ecosystem-wide upper bound is unknown" in record.bounds_explanation


def test_deterministic_json_and_hash_are_input_order_independent() -> None:
    root = pid("a")
    nodes = [node("a", roots=(root,), root_status="ok"), node("b", roots=(root,))]
    edges = [edge(root, pid("a"), pid("b"), 0)]
    forward = analyze_snapshot(nodes, edges, "stable", computed_at=NOW)
    reversed_input = analyze_snapshot(list(reversed(nodes)), list(reversed(edges)), "stable", computed_at=NOW)

    assert forward.inputs_hash == reversed_input.inputs_hash
    assert deterministic_json(forward) == deterministic_json(reversed_input)

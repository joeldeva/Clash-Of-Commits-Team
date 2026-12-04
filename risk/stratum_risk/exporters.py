"""Snapshot exporters for normalized nodes, edges, separate global counts, and manifest."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import networkx as nx

from stratum_risk.mapper import CollectionResult


def export_collection(result: CollectionResult, output_dir: Path) -> dict[str, Path]:
    """Write all normalized snapshot artifacts to output_dir and return file paths."""
    output_dir.mkdir(parents=True, exist_ok=True)

    root_manifest_path = output_dir / "root_manifest.json"
    nodes_path = output_dir / "nodes.json"
    edges_path = output_dir / "edges.json"
    global_counts_path = output_dir / "global_counts.json"
    scoped_graph_path = output_dir / "scoped_graph.json"
    manifest_path = output_dir / "snapshot_manifest.json"

    root_manifest_path.write_text(
        result.root_manifest.model_dump_json(indent=2), encoding="utf-8"
    )

    nodes_payload = {
        "schema_version": "1.0.0",
        "snapshot_id": result.snapshot_manifest.snapshot_id,
        "is_synthetic": result.snapshot_manifest.is_synthetic,
        "count": len(result.nodes),
        "nodes": [n.model_dump(mode="json") for n in result.nodes],
    }
    nodes_path.write_text(json.dumps(nodes_payload, indent=2), encoding="utf-8")

    edges_payload = {
        "schema_version": "1.0.0",
        "snapshot_id": result.snapshot_manifest.snapshot_id,
        "is_synthetic": result.snapshot_manifest.is_synthetic,
        "count": len(result.edges),
        "edges": [e.model_dump(mode="json") for e in result.edges],
    }
    edges_path.write_text(json.dumps(edges_payload, indent=2), encoding="utf-8")

    # Strictly separate global public dependent counts from scoped graph metrics
    global_counts_payload = {
        "schema_version": "1.0.0",
        "snapshot_id": result.snapshot_manifest.snapshot_id,
        "is_synthetic": result.snapshot_manifest.is_synthetic,
        "scope": "GLOBAL_PUBLIC_ECOSYSTEM",
        "warning": (
            "These counts come from deps.dev v3alpha global public index and are NOT scoped "
            "to the seeded snapshot dependency graph. Missing values remain null."
        ),
        "count": len(result.global_counts),
        "records": [g.model_dump(mode="json") for g in result.global_counts],
    }
    global_counts_path.write_text(json.dumps(global_counts_payload, indent=2), encoding="utf-8")

    # Export NetworkX scoped graph in node-link JSON format with basic graph diagnostics
    graph_data: dict[str, Any] = nx.node_link_data(result.graph, edges="links")
    graph_data["nodes"] = sorted(graph_data.get("nodes", []), key=lambda n: str(n.get("id", "")))
    sorted_links = sorted(
        graph_data.get("links", []),
        key=lambda l: (str(l.get("source", "")), str(l.get("target", ""))),
    )
    for link in sorted_links:
        if isinstance(link.get("contexts"), list):
            link["contexts"] = sorted(
                link["contexts"],
                key=lambda c: (
                    str(c.get("root_id", "")),
                    int(c.get("from_node_index", 0)),
                    int(c.get("to_node_index", 0)),
                ),
            )
    graph_data["links"] = sorted_links
    cycles_detected = not nx.is_directed_acyclic_graph(result.graph) if result.graph.number_of_nodes() > 0 else False
    scoped_graph_payload = {
        "schema_version": "1.0.0",
        "snapshot_id": result.snapshot_manifest.snapshot_id,
        "is_synthetic": result.snapshot_manifest.is_synthetic,
        "scope": "SCOPED_SEED_SNAPSHOT",
        "node_count": result.graph.number_of_nodes(),
        "unique_edge_count": result.graph.number_of_edges(),
        "has_cycles": cycles_detected,
        "graph": graph_data,
    }
    scoped_graph_path.write_text(json.dumps(scoped_graph_payload, indent=2), encoding="utf-8")

    manifest_path.write_text(
        result.snapshot_manifest.model_dump_json(indent=2), encoding="utf-8"
    )

    return {
        "root_manifest": root_manifest_path,
        "nodes": nodes_path,
        "edges": edges_path,
        "global_counts": global_counts_path,
        "scoped_graph": scoped_graph_path,
        "snapshot_manifest": manifest_path,
    }

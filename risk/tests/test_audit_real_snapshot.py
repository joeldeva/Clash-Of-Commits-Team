"""Independent audit checks over the captured 25-root production snapshot."""

from __future__ import annotations

import hashlib
import json
import math
from collections import defaultdict, deque
from pathlib import Path

import pytest


RISK_ROOT = Path(__file__).resolve().parent.parent
SNAPSHOT = RISK_ROOT / "data" / "snapshots" / "latest"
CACHE_ROOT = RISK_ROOT / "data" / "cache"


def _load(name: str):
    return json.loads((SNAPSHOT / name).read_text(encoding="utf-8"))


def test_real_snapshot_evidence_integrity_and_baseline_census() -> None:
    snapshot_manifest = _load("snapshot_manifest.json")
    root_manifest = _load("root_manifest.json")
    integration_manifest = _load("integration_manifest.json")
    nodes = _load("nodes.json")
    edges = _load("edges.json")

    assert snapshot_manifest["snapshot_id"] == "snapshot-20261204T151000Z"
    assert integration_manifest["lineage"]["supersedes_snapshot_id"] == "snapshot-20261204T134025Z"
    assert (RISK_ROOT / "data" / "snapshots" / "history" / "snapshot-20261204T134025Z").is_dir()

    assert snapshot_manifest["is_synthetic"] is False
    assert len(root_manifest["roots"]) == 25
    assert nodes["count"] == 558
    assert edges["count"] == 1609
    assert len(snapshot_manifest["evidence_index"]) == 1220
    assert snapshot_manifest["statistics"]["edges_by_dependency_type"]["PEER"] == 8
    assert snapshot_manifest["statistics"]["edges_by_dependency_type"]["OPTIONAL_PEER"] == 1
    assert {root["resolution_tier"] for root in root_manifest["roots"]} == {
        "deps_dev_exact",
        "npm_lockfile_exact",
        "deps_dev_older_indexed",
    }

    # Every published artifact must match exact byte count & SHA-256 checksum
    for checksum in integration_manifest["artifacts"].values():
        raw_bytes = (SNAPSHOT / checksum["path"]).read_bytes()
        assert len(raw_bytes) == checksum["bytes"]
        assert hashlib.sha256(raw_bytes).hexdigest() == checksum["sha256"]

    evidence_keys = {
        (record["source_url"], record["sha256"])
        for record in snapshot_manifest["evidence_index"]
    }
    for edge in edges["edges"]:
        assert (edge["evidence_url"], edge["evidence_sha256"]) in evidence_keys

    for evidence in snapshot_manifest["evidence_index"]:
        url_hash = hashlib.sha256(evidence["source_url"].encode("utf-8")).hexdigest()
        candidates = (
            CACHE_ROOT / "raw" / f"{url_hash}.json",
            CACHE_ROOT / "blobs" / f"{evidence['sha256']}.json",
        )
        record_path = next((path for path in candidates if path.is_file()), None)
        assert record_path is not None, evidence["source_url"]
        record = json.loads(record_path.read_text(encoding="utf-8"))
        assert record["source_url"] == evidence["source_url"]
        assert hashlib.sha256(record["raw_body"].encode("utf-8")).hexdigest() == evidence["sha256"]


def test_independently_recomputed_real_top_five_criticality() -> None:
    """Use only edges.json plus stdlib BFS/math; do not call intelligence implementation."""
    edge_records = _load("edges.json")["edges"]
    published = {
        package["entity_id"]: package
        for package in _load("criticality.json")["packages"]
    }
    reverse_by_root: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    nodes_by_root: dict[str, set[str]] = defaultdict(set)
    for edge in edge_records:
        root = edge["root_id"]
        reverse_by_root[root][edge["target_id"]].add(edge["source_id"])
        nodes_by_root[root].update((edge["source_id"], edge["target_id"]))

    independently_weighted: dict[str, float] = {}
    for target in published:
        minimum_depth: dict[str, int] = {}
        for root, nodes in nodes_by_root.items():
            if target not in nodes:
                continue
            queue = deque([(target, 0)])
            seen = {target}
            while queue:
                current, depth = queue.popleft()
                for consumer in reverse_by_root[root].get(current, set()):
                    if consumer in seen:
                        continue
                    seen.add(consumer)
                    consumer_depth = depth + 1
                    minimum_depth[consumer] = min(
                        minimum_depth.get(consumer, consumer_depth), consumer_depth
                    )
                    queue.append((consumer, consumer_depth))
        independently_weighted[target] = sum(
            0.5 ** (depth - 1) for depth in minimum_depth.values()
        )

    d_max = max(independently_weighted.values())
    expected = {
        "npm:@solana/errors@8.6.0": (35.59375, 1.0),
        "npm:@noble/hashes@1.8.0": (27.75, 0.9329866929689448),
        "npm:@solana/codecs-core@8.6.0": (24.046875, 0.8946829730520695),
        "npm:events@3.3.0": (19.25, 0.8356269973938851),
        "npm:chalk@5.6.2": (18.796875, 0.8293404788005371),
    }
    assert d_max == 35.59375
    for entity_id, (weighted, normalized) in expected.items():
        independent_normalized = math.log1p(independently_weighted[entity_id]) / math.log1p(d_max)
        assert independently_weighted[entity_id] == weighted
        assert independent_normalized == pytest.approx(normalized)
        assert published[entity_id]["weighted_dependent_count"] == weighted
        assert published[entity_id]["normalized_criticality"] == pytest.approx(normalized)

"""Repository adapter for ingesting and querying STRATUM snapshots in PostgreSQL/SQLAlchemy."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from stratum_risk.cache import RawResponseCache, sha256_bytes
from stratum_risk.db.models import (
    Base,
    CoverageWarningRow,
    CriticalityMetricRow,
    DependencyEdgeRow,
    GlobalDependentCountRow,
    PackageVersionRow,
    RawEvidenceRow,
    RepositoryMappingRow,
    RootGraphRow,
    SnapshotRow,
)
from stratum_risk.integration import CriticalityExport, IntegrationManifest
from stratum_risk.models import (
    DependencyEdge,
    GlobalDependentCountRecord,
    PackageNode,
    RootManifest,
    SnapshotManifest,
    classify_warning_category,
)


class DatabaseStorageAdapter:
    """Persistent storage adapter backed by SQLAlchemy (PostgreSQL in production, SQLite for tests)."""

    def __init__(self, database_url: str, *, echo: bool = False) -> None:
        self.database_url = database_url
        self.engine: Engine = create_engine(database_url, echo=echo, future=True)

    def create_schema(self) -> None:
        """Create tables directly (useful for local/test DBs; production uses Alembic)."""
        Base.metadata.create_all(self.engine)

    def ingest_snapshot(
        self,
        snapshot_dir: Path,
        *,
        cache_dir: Path | None = None,
        include_raw_bodies: bool = True,
        skip_if_exists: bool = False,
        verify_checksums: bool = True,
    ) -> str:
        """Persist a full exported snapshot into PostgreSQL without overwriting historical evidence."""
        im = IntegrationManifest.model_validate_json(
            (snapshot_dir / "integration_manifest.json").read_text(encoding="utf-8")
        )
        if verify_checksums:
            for key, checksum in im.artifacts.items():
                artifact_path = snapshot_dir / checksum.path
                if not artifact_path.is_file():
                    raise ValueError(
                        f"Missing snapshot artifact {key} ({checksum.path}) in {snapshot_dir}"
                    )
                raw = artifact_path.read_bytes()
                digest = sha256_bytes(raw)
                if len(raw) != checksum.bytes or digest != checksum.sha256:
                    raise ValueError(
                        f"Checksum verification failed for {checksum.path} in {snapshot_dir}: "
                        f"expected=({checksum.sha256}, {checksum.bytes}), "
                        f"actual=({digest}, {len(raw)})"
                    )
        sm = SnapshotManifest.model_validate_json(
            (snapshot_dir / "snapshot_manifest.json").read_text(encoding="utf-8")
        )
        rm = RootManifest.model_validate_json(
            (snapshot_dir / "root_manifest.json").read_text(encoding="utf-8")
        )
        crit = CriticalityExport.model_validate_json(
            (snapshot_dir / "criticality.json").read_text(encoding="utf-8")
        )
        nodes = [
            PackageNode.model_validate(n)
            for n in json.loads((snapshot_dir / "nodes.json").read_text(encoding="utf-8")).get(
                "nodes", []
            )
        ]
        edges = [
            DependencyEdge.model_validate(e)
            for e in json.loads((snapshot_dir / "edges.json").read_text(encoding="utf-8")).get(
                "edges", []
            )
        ]
        gc_path = snapshot_dir / "global_counts.json"
        global_counts = (
            [
                GlobalDependentCountRecord.model_validate(r)
                for r in json.loads(gc_path.read_text(encoding="utf-8")).get("records", [])
            ]
            if gc_path.is_file()
            else []
        )

        resolved_cache = cache_dir or (snapshot_dir.parent.parent / "cache" / "raw")
        cache = RawResponseCache(cache_dir=resolved_cache, mode="read_only")

        with Session(self.engine) as session:
            existing = session.get(SnapshotRow, im.snapshot_id)
            if existing is not None:
                if skip_if_exists:
                    if (
                        existing.inputs_hash != im.inputs_hash
                        or existing.mapper_method_version != im.mapper_method_version
                        or existing.intelligence_method_version != im.intelligence_method_version
                    ):
                        raise ValueError(
                            f"Snapshot {im.snapshot_id!r} already exists in DB with conflicting provenance: "
                            f"db=(inputs_hash={existing.inputs_hash}, mapper={existing.mapper_method_version}, "
                            f"intelligence={existing.intelligence_method_version}) vs "
                            f"incoming=(inputs_hash={im.inputs_hash}, mapper={im.mapper_method_version}, "
                            f"intelligence={im.intelligence_method_version})."
                        )
                    return im.snapshot_id
                raise ValueError(
                    f"Snapshot {im.snapshot_id!r} already exists in DB; refusing to overwrite."
                )

            session.add(
                SnapshotRow(
                    snapshot_id=im.snapshot_id,
                    manifest_id=rm.manifest_id,
                    ecosystem=sm.ecosystem,
                    inputs_hash=im.inputs_hash,
                    mapper_method_version=im.mapper_method_version,
                    intelligence_method_version=im.intelligence_method_version,
                    is_synthetic=im.is_synthetic,
                    created_at=im.created_at,
                    computed_at=im.computed_at,
                    normalization_d_max=crit.normalization_d_max,
                    statistics_json=im.statistics,
                )
            )

            # Persist raw evidence (deduplicated by (source_url, sha256), never overwritten)
            for ev in sm.evidence_index:
                exists_ev = session.execute(
                    select(RawEvidenceRow.id).where(
                        RawEvidenceRow.source_url == ev.source_url,
                        RawEvidenceRow.sha256 == ev.sha256,
                    )
                ).first()
                if exists_ev is not None:
                    continue
                raw_body: str | None = None
                content_type: str | None = None
                blob_ref = ev.raw_response_ref
                if include_raw_bodies:
                    rec = cache.read_record(
                        source_url=ev.source_url,
                        sha256=ev.sha256,
                        envelope_id=ev.envelope_id,
                    )
                    if rec is not None and rec.sha256 == ev.sha256:
                        raw_body = rec.raw_body
                        content_type = rec.content_type
                        blob_ref = rec.blob_ref or blob_ref
                session.add(
                    RawEvidenceRow(
                        source_url=ev.source_url,
                        sha256=ev.sha256,
                        fetched_at=ev.fetched_at,
                        status_code=ev.status_code,
                        content_type=content_type,
                        blob_ref=blob_ref,
                        envelope_id=ev.envelope_id,
                        raw_body=raw_body,
                    )
                )

            for root in rm.roots:
                session.add(
                    RootGraphRow(
                        snapshot_id=im.snapshot_id,
                        root_entity_id=root.package_id,
                        package_name=root.name,
                        approval_status=root.approval_status,
                        requested_version=root.requested_version,
                        resolved_version=root.resolved_version,
                        analyzed_version=root.analyzed_version,
                        resolution_source=root.resolution_source,
                        resolution_tier=root.resolution_tier,
                        resolution_status=root.resolution_status,
                    )
                )

            for node in nodes:
                session.add(
                    PackageVersionRow(
                        snapshot_id=im.snapshot_id,
                        entity_id=node.id,
                        canonical_name=node.canonical_name,
                        version=node.version,
                        ecosystem=node.ecosystem,
                        is_seed=node.is_seed,
                        requested_version=node.requested_version,
                        analyzed_version=node.analyzed_version,
                        resolution_tier=node.resolution_tier,
                        reused_from_snapshot_id=node.reused_from_snapshot_id,
                        installation_occurrences_count=node.installation_occurrences_count,
                        dependency_resolution_status=node.dependency_resolution_status,
                        data_completeness=node.data_completeness,
                        published_at=node.published_at,
                        is_deprecated=node.is_deprecated,
                        deprecated_reason=node.deprecated_reason,
                        licenses_json=node.licenses,
                        npm_maintainers_count=node.npm_maintainers_count,
                        min_depth=node.min_depth,
                        scoped_in_degree=node.scoped_in_degree,
                        scoped_out_degree=node.scoped_out_degree,
                        observed_in_roots_json=node.observed_in_roots,
                        metadata_json=node.model_dump(mode="json"),
                    )
                )
                gh = node.github_mapping
                session.add(
                    RepositoryMappingRow(
                        snapshot_id=im.snapshot_id,
                        entity_id=node.id,
                        canonical_repo=gh.canonical_repo if gh else None,
                        owner=gh.owner if gh else None,
                        repo=gh.repo if gh else None,
                        subpath=gh.subpath if gh else None,
                        raw_url=gh.raw_url if gh else None,
                        mapping_source=gh.mapping_source if gh else None,
                        confidence=gh.confidence if gh else "UNKNOWN",
                        candidate_urls_json=gh.candidate_urls if gh else [],
                    )
                )

            for edge in edges:
                session.add(
                    DependencyEdgeRow(
                        snapshot_id=im.snapshot_id,
                        edge_id=edge.edge_id,
                        root_id=edge.root_id,
                        source_id=edge.source_id,
                        target_id=edge.target_id,
                        relation=edge.relation,
                        dependency_type=edge.dependency_type,
                        declared_alias=edge.declared_alias,
                        requirement=edge.requirement,
                        target_relation_in_root=edge.target_relation_in_root,
                        from_node_index=edge.from_node_index,
                        to_node_index=edge.to_node_index,
                        source_occurrence_id=edge.source_occurrence_id,
                        target_occurrence_id=edge.target_occurrence_id,
                        source_occurrence_path=edge.source_occurrence_path,
                        target_occurrence_path=edge.target_occurrence_path,
                        source_depth_in_root=edge.source_depth_in_root,
                        target_depth_in_root=edge.target_depth_in_root,
                        transaction_label=edge.transaction_label,
                        ownership_label=edge.ownership_label,
                        funding_label=edge.funding_label,
                        overall_label=edge.overall_label,
                        evidence_url=edge.evidence_url,
                        evidence_sha256=edge.evidence_sha256,
                        evidence_envelope_id=edge.evidence_envelope_id,
                        raw_response_ref=edge.raw_response_ref,
                        observed_at=edge.observed_at,
                    )
                )

            for rec in crit.metric_records:
                session.add(
                    CriticalityMetricRow(
                        snapshot_id=im.snapshot_id,
                        entity_id=rec.entity_id,
                        component_name=rec.component_name,
                        value_low=float(rec.value_low),
                        value_high=float(rec.value_high) if rec.value_high is not None else None,
                        method_version=rec.method_version,
                        inputs_hash=rec.inputs_hash,
                        computed_at=rec.computed_at,
                        scope=rec.scope,
                        ecosystem_wide_upper_bound=rec.ecosystem_wide_upper_bound,
                        scope_root_ids_json=rec.scope_root_ids,
                        evidence_references_json=[
                            e.model_dump(mode="json") for e in rec.evidence_references
                        ],
                        bounds_explanation=rec.bounds_explanation,
                    )
                )

            for w in im.coverage_warnings:
                session.add(
                    CoverageWarningRow(
                        snapshot_id=im.snapshot_id,
                        code=w.code,
                        severity=w.severity,
                        category=w.category or classify_warning_category(w.code, w.severity),
                        package_id=w.package_id,
                        root_id=w.root_id,
                        source_url=w.source_url,
                        message=w.message,
                    )
                )

            for gc in global_counts:
                session.add(
                    GlobalDependentCountRow(
                        snapshot_id=im.snapshot_id,
                        package_id=gc.package_id,
                        name=gc.name,
                        version=gc.version,
                        scope=gc.scope,
                        dependent_count=gc.dependent_count,
                        direct_dependent_count=gc.direct_dependent_count,
                        indirect_dependent_count=gc.indirect_dependent_count,
                        status=gc.status,
                        warning=gc.warning,
                        evidence_url=gc.evidence.source_url if gc.evidence else None,
                        evidence_sha256=gc.evidence.sha256 if gc.evidence else None,
                    )
                )

            session.commit()
        return im.snapshot_id

    def list_snapshots(self) -> list[dict[str, Any]]:
        """List stored snapshots ordered newest first."""
        with Session(self.engine) as session:
            rows = session.scalars(
                select(SnapshotRow).order_by(SnapshotRow.created_at.desc())
            ).all()
            return [
                {
                    "snapshot_id": r.snapshot_id,
                    "inputs_hash": r.inputs_hash,
                    "ecosystem": r.ecosystem,
                    "is_synthetic": r.is_synthetic,
                    "created_at": r.created_at.isoformat(),
                    "normalization_d_max": r.normalization_d_max,
                    "statistics": r.statistics_json,
                }
                for r in rows
            ]

    def query_top_criticality(
        self, snapshot_id: str, *, limit: int = 20
    ) -> list[dict[str, Any]]:
        """Query top packages by normalized criticality from persistent storage."""
        with Session(self.engine) as session:
            rows = session.scalars(
                select(CriticalityMetricRow)
                .where(
                    CriticalityMetricRow.snapshot_id == snapshot_id,
                    CriticalityMetricRow.component_name == "dependency.normalized_criticality",
                )
                .order_by(CriticalityMetricRow.value_low.desc(), CriticalityMetricRow.entity_id.asc())
                .limit(limit)
            ).all()
            return [
                {
                    "entity_id": r.entity_id,
                    "normalized_criticality": r.value_low,
                    "scope": r.scope,
                    "ecosystem_wide_upper_bound": r.ecosystem_wide_upper_bound,
                    "method_version": r.method_version,
                    "inputs_hash": r.inputs_hash,
                }
                for r in rows
            ]

    def export_snapshot_json(self, snapshot_id: str, output_dir: Path) -> dict[str, Path]:
        """Export core JSON artifacts from DB storage for offline portability."""
        output_dir.mkdir(parents=True, exist_ok=True)
        with Session(self.engine) as session:
            snap = session.get(SnapshotRow, snapshot_id)
            if snap is None:
                raise KeyError(f"Snapshot {snapshot_id!r} not found in database.")
            pkg_rows = session.scalars(
                select(PackageVersionRow)
                .where(PackageVersionRow.snapshot_id == snapshot_id)
                .order_by(PackageVersionRow.entity_id.asc())
            ).all()
            edge_rows = session.scalars(
                select(DependencyEdgeRow)
                .where(DependencyEdgeRow.snapshot_id == snapshot_id)
                .order_by(DependencyEdgeRow.root_id.asc(), DependencyEdgeRow.edge_id.asc())
            ).all()
            gc_rows = session.scalars(
                select(GlobalDependentCountRow)
                .where(GlobalDependentCountRow.snapshot_id == snapshot_id)
                .order_by(GlobalDependentCountRow.package_id.asc())
            ).all()

        nodes_path = output_dir / "nodes.json"
        nodes_path.write_text(
            json.dumps(
                {
                    "schema_version": "1.0.0",
                    "snapshot_id": snapshot_id,
                    "count": len(pkg_rows),
                    "nodes": [r.metadata_json for r in pkg_rows],
                },
                indent=2,
                sort_keys=True,
            ),
            encoding="utf-8",
        )

        edges_path = output_dir / "edges.json"
        edges_path.write_text(
            json.dumps(
                {
                    "schema_version": "1.0.0",
                    "snapshot_id": snapshot_id,
                    "count": len(edge_rows),
                    "edges": [
                        {
                            "edge_id": e.edge_id,
                            "root_id": e.root_id,
                            "source_id": e.source_id,
                            "target_id": e.target_id,
                            "relation": e.relation,
                            "dependency_type": e.dependency_type,
                            "declared_alias": e.declared_alias,
                            "requirement": e.requirement,
                            "target_relation_in_root": e.target_relation_in_root,
                            "from_node_index": e.from_node_index,
                            "to_node_index": e.to_node_index,
                            "source_occurrence_id": e.source_occurrence_id,
                            "target_occurrence_id": e.target_occurrence_id,
                            "source_occurrence_path": e.source_occurrence_path,
                            "target_occurrence_path": e.target_occurrence_path,
                            "source_depth_in_root": e.source_depth_in_root,
                            "target_depth_in_root": e.target_depth_in_root,
                            "transaction_label": e.transaction_label,
                            "ownership_label": e.ownership_label,
                            "funding_label": e.funding_label,
                            "overall_label": e.overall_label,
                            "evidence_url": e.evidence_url,
                            "evidence_sha256": e.evidence_sha256,
                            "evidence_envelope_id": e.evidence_envelope_id,
                            "raw_response_ref": e.raw_response_ref,
                            "observed_at": e.observed_at.isoformat(),
                        }
                        for e in edge_rows
                    ],
                },
                indent=2,
                sort_keys=True,
            ),
            encoding="utf-8",
        )

        gc_path = output_dir / "global_counts.json"
        gc_path.write_text(
            json.dumps(
                {
                    "schema_version": "1.0.0",
                    "snapshot_id": snapshot_id,
                    "scope": "GLOBAL_PUBLIC_ECOSYSTEM",
                    "count": len(gc_rows),
                    "records": [
                        {
                            "package_id": g.package_id,
                            "name": g.name,
                            "version": g.version,
                            "scope": g.scope,
                            "dependent_count": g.dependent_count,
                            "direct_dependent_count": g.direct_dependent_count,
                            "indirect_dependent_count": g.indirect_dependent_count,
                            "status": g.status,
                            "warning": g.warning,
                        }
                        for g in gc_rows
                    ],
                },
                indent=2,
                sort_keys=True,
            ),
            encoding="utf-8",
        )

        return {"nodes": nodes_path, "edges": edges_path, "global_counts": gc_path}

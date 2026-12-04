"""Optional standalone zero-dependency HTML preview for local snapshot inspection.

Not a main frontend; embeds the exported JSON summary and Cytoscape graph elements
into a single offline-capable HTML file for local inspection.
"""

from __future__ import annotations

import html
import json
from typing import Any


def render_standalone_html_preview(
    *,
    snapshot_id: str,
    inputs_hash: str,
    statistics: dict[str, Any],
    criticality_packages: list[dict[str, Any]],
    blast_targets: list[dict[str, Any]],
    cytoscape_elements: dict[str, Any],
    global_counts: list[dict[str, Any]],
    coverage_warnings: list[dict[str, Any]],
) -> str:
    """Render a self-contained HTML inspection page that works completely offline."""
    payload = {
        "snapshot_id": snapshot_id,
        "inputs_hash": inputs_hash,
        "statistics": statistics,
        "criticality_packages": criticality_packages,
        "blast_targets": {t["target_entity_id"]: t for t in blast_targets},
        "cytoscape": cytoscape_elements,
        "global_counts": global_counts,
        "coverage_warnings": coverage_warnings,
    }
    # Escape </script> safely when embedding JSON inside HTML
    embedded_json = json.dumps(payload, sort_keys=True, ensure_ascii=False).replace(
        "</", "<\\/"
    )
    safe_title = html.escape(f"STRATUM Dependency Preview — {snapshot_id}")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{safe_title}</title>
  <style>
    :root {{
      --bg: #0f172a;
      --panel: #1e293b;
      --border: #334155;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --warn: #fbbf24;
      --seed: #22c55e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg); color: var(--text); line-height: 1.45;
    }}
    header {{
      padding: 16px 24px; border-bottom: 1px solid var(--border);
      display: flex; flex-wrap: wrap; gap: 16px; align-items: baseline; justify-content: space-between;
    }}
    header h1 {{ margin: 0; font-size: 18px; }}
    .meta {{ font-size: 12px; color: var(--muted); font-family: ui-monospace, monospace; }}
    .banner {{
      margin: 12px 24px 0; padding: 10px 14px; border-radius: 6px;
      background: rgba(251, 191, 36, 0.1); border: 1px solid rgba(251, 191, 36, 0.35);
      font-size: 13px; color: #fde68a;
    }}
    .stats {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 10px; padding: 16px 24px 0;
    }}
    .stat {{
      background: var(--panel); border: 1px solid var(--border); border-radius: 6px; padding: 10px 12px;
    }}
    .stat .label {{ font-size: 11px; color: var(--muted); text-transform: uppercase; }}
    .stat .val {{ font-size: 20px; font-weight: 600; margin-top: 2px; }}
    main {{
      display: grid; grid-template-columns: 1.2fr 1fr; gap: 16px; padding: 16px 24px 24px;
    }}
    @media (max-width: 1000px) {{ main {{ grid-template-columns: 1fr; }} }}
    .card {{
      background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
      padding: 14px; display: flex; flex-direction: column; gap: 10px;
    }}
    .card h2 {{ margin: 0; font-size: 15px; }}
    .controls {{ display: flex; gap: 8px; flex-wrap: wrap; }}
    input, select {{
      background: #0f172a; color: var(--text); border: 1px solid var(--border);
      border-radius: 6px; padding: 6px 10px; font-size: 13px;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
    th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-weight: 600; position: sticky; top: 0; background: var(--panel); }}
    tr.selectable {{ cursor: pointer; }}
    tr.selectable:hover, tr.selected {{ background: rgba(56, 189, 248, 0.14); }}
    .scroll {{ max-height: 420px; overflow: auto; border: 1px solid var(--border); border-radius: 6px; }}
    .pill {{
      display: inline-block; padding: 1px 6px; border-radius: 999px; font-size: 11px;
      background: rgba(56, 189, 248, 0.15); color: var(--accent);
    }}
    .pill.seed {{ background: rgba(34, 197, 94, 0.16); color: var(--seed); }}
    .pill.warn {{ background: rgba(251, 191, 36, 0.16); color: var(--warn); }}
    pre {{
      background: #0b1120; border: 1px solid var(--border); border-radius: 6px;
      padding: 10px; font-size: 11px; overflow: auto; max-height: 260px; margin: 0;
    }}
    svg {{ width: 100%; height: 340px; background: #0b1120; border: 1px solid var(--border); border-radius: 6px; }}
  </style>
</head>
<body>
  <header>
    <div>
      <h1>STRATUM Feature 3 — Local Dependency Preview</h1>
      <div class="meta">Standalone offline preview (not the Next.js frontend)</div>
    </div>
    <div class="meta" id="header-meta"></div>
  </header>
  <div class="banner">
    <strong>Scope &amp; Integrity Notice:</strong> Metrics reflect only the materialized, root-scoped snapshot graph.
    Global <code>deps.dev/v3alpha</code> counts are displayed separately and never mixed into criticality.
    No funding or maintainer claims are inferred or invented here.
  </div>
  <section class="stats" id="stats-grid"></section>
  <main>
    <div class="card">
      <h2>Packages &amp; Criticality (Click a row to inspect Blast Radius)</h2>
      <div class="controls">
        <input id="search-box" type="search" placeholder="Filter package id or name..." />
        <select id="root-filter"><option value="">All root contexts</option></select>
      </div>
      <div class="scroll">
        <table>
          <thead>
            <tr>
              <th>Package</th><th>Direct</th><th>Indirect</th><th>Unique</th><th>Weighted D</th><th>C</th>
            </tr>
          </thead>
          <tbody id="pkg-tbody"></tbody>
        </table>
      </div>
      <h2>Root-Scoped Subgraph (Selected Root or Seed Context)</h2>
      <svg id="graph-svg" viewBox="0 0 700 340"></svg>
    </div>
    <div class="card">
      <h2>Blast Radius Inspector (Exposure Only)</h2>
      <div id="blast-summary" class="meta">Select a package row on the left.</div>
      <div class="scroll" style="max-height: 240px;">
        <table>
          <thead><tr><th>Affected Consumer</th><th>Min Depth</th><th>Roots</th><th>Sample Shortest Path</th></tr></thead>
          <tbody id="blast-tbody"></tbody>
        </table>
      </div>
      <h2>Global Public Counts (deps.dev v3alpha — Separate)</h2>
      <div class="scroll" style="max-height: 180px;">
        <table>
          <thead><tr><th>Seed Package</th><th>Status</th><th>Total</th><th>Direct</th><th>Indirect</th></tr></thead>
          <tbody id="global-tbody"></tbody>
        </table>
      </div>
      <h2>Coverage &amp; Scope Warnings</h2>
      <pre id="warnings-pre"></pre>
    </div>
  </main>
  <script id="stratum-data" type="application/json">{embedded_json}</script>
  <script>
    function esc(value) {{
      return String(value ?? "").replace(/[&<>"']/g, ch => ({{
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
      }}[ch]));
    }}

    const DATA = JSON.parse(document.getElementById("stratum-data").textContent);
    document.getElementById("header-meta").textContent =
      `snapshot=${{DATA.snapshot_id}} | inputs_hash=${{DATA.inputs_hash.slice(0, 12)}}...`;

    const stats = DATA.statistics || {{}};
    const statItems = [
      ["Seeds Pinned", `${{stats.roots_pinned ?? 0}} / ${{stats.seed_packages_requested ?? 0}}`],
      ["Root Graphs OK", `${{stats.roots_graph_ok ?? 0}} (fail=${{stats.roots_graph_failed ?? 0}})`],
      ["Unique Nodes", stats.total_unique_nodes ?? DATA.criticality_packages.length],
      ["Root-Context Edges", stats.total_root_context_edges ?? 0],
      ["GitHub Mapped", `${{stats.nodes_with_github_mapping ?? 0}} / ${{stats.total_unique_nodes ?? 0}}`],
      ["Warnings", (DATA.coverage_warnings || []).length]
    ];
    document.getElementById("stats-grid").innerHTML = statItems.map(
      ([k, v]) => `<div class="stat"><div class="label">${{esc(k)}}</div><div class="val">${{esc(v)}}</div></div>`
    ).join("");

    const rootFilter = document.getElementById("root-filter");
    (DATA.cytoscape.root_ids || []).forEach(rid => {{
      const opt = document.createElement("option");
      opt.value = rid; opt.textContent = rid;
      rootFilter.appendChild(opt);
    }});

    const searchBox = document.getElementById("search-box");
    const pkgTbody = document.getElementById("pkg-tbody");
    let selectedId = (DATA.criticality_packages[0] || {{}}).entity_id || null;

    function renderPackages() {{
      const q = searchBox.value.trim().toLowerCase();
      const rid = rootFilter.value;
      const rows = DATA.criticality_packages
        .filter(p => (!q || p.entity_id.toLowerCase().includes(q)) && (!rid || (p.root_contexts || []).includes(rid)))
        .sort((a, b) => (b.normalized_criticality - a.normalized_criticality) || a.entity_id.localeCompare(b.entity_id));
      pkgTbody.innerHTML = rows.map(p => `
        <tr class="selectable ${{p.entity_id === selectedId ? "selected" : ""}}" data-id="${{esc(p.entity_id)}}">
          <td>${{esc(p.entity_id)}} ${{p.is_seed ? '<span class="pill seed">seed</span>' : ''}}</td>
          <td>${{esc(p.direct_dependent_count)}}</td>
          <td>${{esc(p.indirect_only_dependent_count)}}</td>
          <td>${{esc(p.unique_total_dependent_count)}}</td>
          <td>${{esc(Number(p.weighted_dependent_count).toFixed(3))}}</td>
          <td>${{esc(Number(p.normalized_criticality).toFixed(3))}}</td>
        </tr>
      `).join("");
      pkgTbody.querySelectorAll("tr").forEach(tr => {{
        tr.addEventListener("click", () => {{ selectedId = tr.dataset.id; renderPackages(); renderBlast(); }});
      }});
    }}

    function renderBlast() {{
      const b = DATA.blast_targets[selectedId];
      const summary = document.getElementById("blast-summary");
      const tbody = document.getElementById("blast-tbody");
      if (!b) {{ summary.textContent = "No blast radius selected."; tbody.innerHTML = ""; return; }}
      summary.textContent =
        `${{b.target_entity_id}} | direct=${{b.direct_dependent_count}} | indirect_only=${{b.indirect_only_dependent_count}} | unique=${{b.unique_total_dependent_count}} | weighted=${{b.weighted_dependent_count.toFixed(3)}} | exposure_only=${{b.exposure_only}}`;
      tbody.innerHTML = (b.affected_identities || []).map(a => {{
        const p0 = (a.paths && a.paths[0]) ? a.paths[0].package_ids.join(" -> ") : "";
        return `<tr><td>${{esc(a.entity_id)}}</td><td>${{esc(a.minimum_depth)}}</td><td>${{esc((a.observed_in_root_ids || []).join(", "))}}</td><td>${{esc(p0)}}</td></tr>`;
      }}).join("") || '<tr><td colspan="4">No downstream dependents in materialized snapshot.</td></tr>';
    }}

    function renderGraph() {{
      const svg = document.getElementById("graph-svg");
      const rid = rootFilter.value || (DATA.cytoscape.root_ids || [])[0] || "";
      const allEdges = ((DATA.cytoscape.elements || {{}}).edges || []).filter(e => !rid || e.data.root_id === rid);
      const nodeIds = new Set();
      allEdges.forEach(e => {{ nodeIds.add(e.data.source); nodeIds.add(e.data.target); }});
      if (rid && nodeIds.size === 0) nodeIds.add(rid);
      const nodes = Array.from(nodeIds).slice(0, 35);
      const nSet = new Set(nodes);
      const pos = {{}};
      const cx = 350, cy = 170, rx = 280, ry = 130;
      nodes.forEach((id, i) => {{
        const angle = (2 * Math.PI * i) / Math.max(nodes.length, 1);
        pos[id] = [cx + rx * Math.cos(angle), cy + ry * Math.sin(angle)];
      }});
      const edgesSvg = allEdges.filter(e => nSet.has(e.data.source) && nSet.has(e.data.target)).slice(0, 80).map(e => {{
        const [x1, y1] = pos[e.data.source]; const [x2, y2] = pos[e.data.target];
        return `<line x1="${{esc(x1)}}" y1="${{esc(y1)}}" x2="${{esc(x2)}}" y2="${{esc(y2)}}" stroke="#475569" stroke-width="1" />`;
      }}).join("");
      const nodesSvg = nodes.map(id => {{
        const [x, y] = pos[id];
        const isRoot = id === rid;
        return `<g><circle cx="${{esc(x)}}" cy="${{esc(y)}}" r="${{isRoot ? 7 : 4.5}}" fill="${{isRoot ? '#22c55e' : '#38bdf8'}}" /><title>${{esc(id)}}</title></g>`;
      }}).join("");
      svg.innerHTML = edgesSvg + nodesSvg + `<text x="10" y="20" fill="#94a3b8" font-size="11">Showing ${{esc(nodes.length)}} nodes for root: ${{esc(rid || 'all')}}</text>`;
    }}

    document.getElementById("global-tbody").innerHTML = (DATA.global_counts || []).map(g => `
      <tr>
        <td>${{esc(g.package_id)}}</td>
        <td><span class="pill ${{g.status === 'ok' ? '' : 'warn'}}">${{esc(g.status)}}</span></td>
        <td>${{esc(g.dependent_count ?? "null")}}</td>
        <td>${{esc(g.direct_dependent_count ?? "null")}}</td>
        <td>${{esc(g.indirect_dependent_count ?? "null")}}</td>
      </tr>
    `).join("");

    document.getElementById("warnings-pre").textContent = JSON.stringify(DATA.coverage_warnings || [], null, 2);
    searchBox.addEventListener("input", renderPackages);
    rootFilter.addEventListener("change", () => {{ renderPackages(); renderGraph(); }});
    renderPackages();
    renderBlast();
    renderGraph();
  </script>
</body>
</html>
"""

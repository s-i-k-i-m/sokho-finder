"""Self-contained interactive HTML OSINT dossier generator (Catppuccin Mocha theme)."""

from __future__ import annotations

import html
import json
from typing import Any


def render_html_dossier(report: dict[str, Any]) -> str:
    """Render report dictionary as an offline interactive HTML dashboard with SVG entity graph."""
    mode = html.escape(str(report.get("mode", "scan")))
    target = html.escape(str(report.get("target", "-")))
    generated_at = html.escape(str(report.get("generated_at", "")))
    results = report.get("results", {})
    correlation = results.get("correlation", {})
    stats = correlation.get("stats", {})
    findings = correlation.get("findings", [])

    report_json = json.dumps(report, ensure_ascii=False, indent=2).replace("</", "<\\/")
    graph_json = json.dumps(
        {
            "nodes": correlation.get("nodes", []),
            "edges": correlation.get("edges", []),
        },
        ensure_ascii=False,
    ).replace("</", "<\\/")

    findings_html = ""
    for f in findings:
        sev = html.escape(str(f.get("severity", "info")))
        title = html.escape(str(f.get("title", "")))
        detail = html.escape(str(f.get("detail", "")))
        findings_html += (
            f'<div class="finding sev-{sev}">'
            f'<span class="badge">{sev.upper()}</span>'
            f'<div><strong>{title}</strong><div class="muted">{detail}</div></div>'
            f"</div>"
        )
    if not findings_html:
        findings_html = '<div class="muted">No notable findings or risk indicators recorded.</div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Sokho Finder Dossier — {target}</title>
  <style>
    :root {{
      --bg: #1e1e2e; --surface: #181825; --card: #24273a; --border: #363a4f;
      --text: #cad3f5; --muted: #a5adcb; --accent: #89b4fa; --green: #a6e3a1;
      --yellow: #f9e2af; --red: #f38ba8; --mauve: #cba6f7; --teal: #94e2d5;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
      background: var(--bg); color: var(--text); line-height: 1.6;
    }}
    header {{
      background: var(--surface); border-bottom: 1px solid var(--border);
      padding: 20px 32px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
    }}
    header h1 {{ margin: 0; font-size: 1.4rem; color: var(--mauve); }}
    .meta {{ font-size: 0.85rem; color: var(--muted); }}
    main {{ max-width: 1280px; margin: 24px auto; padding: 0 20px; display: grid; gap: 20px; }}
    .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; }}
    .card {{
      background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px;
    }}
    .kpi-val {{ font-size: 1.8rem; font-weight: 700; color: var(--accent); }}
    .kpi-label {{ font-size: 0.85rem; color: var(--muted); }}
    h2 {{ margin-top: 0; font-size: 1.1rem; color: var(--teal); border-bottom: 1px solid var(--border); padding-bottom: 8px; }}
    .finding {{
      display: flex; align-items: flex-start; gap: 12px; padding: 10px 12px;
      background: var(--surface); border-radius: 8px; margin-bottom: 8px; border-left: 4px solid var(--accent);
    }}
    .finding.sev-high {{ border-left-color: var(--red); }}
    .finding.sev-medium {{ border-left-color: var(--yellow); }}
    .finding.sev-low {{ border-left-color: var(--teal); }}
    .badge {{
      font-size: 0.72rem; font-weight: 700; padding: 2px 8px; border-radius: 999px;
      background: var(--border); color: var(--text); min-width: 68px; text-align: center;
    }}
    .muted {{ color: var(--muted); font-size: 0.85rem; word-break: break-all; }}
    #graph-box {{
      width: 100%; height: 420px; background: var(--surface); border-radius: 10px;
      border: 1px solid var(--border); position: relative; overflow: hidden;
    }}
    svg {{ width: 100%; height: 100%; }}
    .node-label {{ fill: var(--text); font-size: 11px; pointer-events: none; }}
    input.search {{
      width: 100%; padding: 10px 14px; border-radius: 8px; border: 1px solid var(--border);
      background: var(--surface); color: var(--text); margin-bottom: 12px;
    }}
    pre {{
      background: var(--surface); padding: 14px; border-radius: 8px; overflow: auto;
      max-height: 460px; font-size: 0.82rem; color: var(--green);
    }}
  </style>
</head>
<body>
  <header>
    <div>
      <h1>Sokho Finder v2.0 — OSINT Intelligence Dossier</h1>
      <div class="muted">Mode: {mode} | Target: {target}</div>
    </div>
    <div class="meta">Generated: {generated_at}</div>
  </header>
  <main>
    <section class="kpi-grid">
      <div class="card"><div class="kpi-val">{stats.get("exposure_score", 0)}/100</div><div class="kpi-label">Exposure Score</div></div>
      <div class="card"><div class="kpi-val">{stats.get("node_count", 0)}</div><div class="kpi-label">Discovered Entities</div></div>
      <div class="card"><div class="kpi-val">{stats.get("edge_count", 0)}</div><div class="kpi-label">Correlated Relations</div></div>
      <div class="card"><div class="kpi-val">{stats.get("finding_count", 0)}</div><div class="kpi-label">Findings & Alerts</div></div>
    </section>

    <section class="card">
      <h2>Interactive Entity Relationship Graph</h2>
      <div id="graph-box"><svg id="graph-svg" viewBox="0 0 900 420"></svg></div>
      <div id="node-inspector" class="muted" style="margin-top:8px;">Click any node to inspect entity details.</div>
    </section>

    <section class="card">
      <h2>Key Findings & Leads</h2>
      {findings_html}
    </section>

    <section class="card">
      <h2>Structured Raw Data (JSON)</h2>
      <input class="search" id="json-filter" placeholder="Filter JSON lines..." />
      <pre id="raw-json">{html.escape(report_json)}</pre>
    </section>
  </main>

  <script>
    const graphData = {graph_json};
    const svg = document.getElementById("graph-svg");
    const inspector = document.getElementById("node-inspector");
    const rawPre = document.getElementById("raw-json");
    const fullLines = rawPre.textContent.split("\\n");

    document.getElementById("json-filter").addEventListener("input", (e) => {{
      const q = e.target.value.trim().toLowerCase();
      rawPre.textContent = q ? fullLines.filter(l => l.toLowerCase().includes(q)).join("\\n") : fullLines.join("\\n");
    }});

    (function renderGraph() {{
      const nodes = graphData.nodes || [];
      const edges = graphData.edges || [];
      if (!nodes.length) {{
        inspector.textContent = "Entity graph is available for combined scans or targets with correlated entities.";
        return;
      }}
      const W = 900, H = 420, cx = W / 2, cy = H / 2;
      const colors = {{
        username: "#cba6f7", email: "#f9e2af", phone: "#94e2d5", domain: "#89b4fa",
        subdomain: "#74c7ec", ip: "#f38ba8", profile: "#a6e3a1", person: "#fab387",
        org: "#b4befe", location: "#f38ba8", file: "#eba0ac"
      }};
      const pos = {{}};
      nodes.forEach((n, i) => {{
        if (i === 0) {{ pos[n.id] = {{ x: cx, y: cy }}; }}
        else {{
          const angle = (2 * Math.PI * (i - 1)) / Math.max(1, nodes.length - 1);
          const rx = 280 + (i % 2) * 80, ry = 135 + (i % 3) * 28;
          pos[n.id] = {{ x: cx + rx * Math.cos(angle), y: cy + ry * Math.sin(angle) }};
        }}
      }});

      edges.forEach((e) => {{
        const a = pos[e.source], b = pos[e.target];
        if (!a || !b) return;
        const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
        line.setAttribute("x1", a.x); line.setAttribute("y1", a.y);
        line.setAttribute("x2", b.x); line.setAttribute("y2", b.y);
        line.setAttribute("stroke", "#45475a"); line.setAttribute("stroke-width", "1.4");
        svg.appendChild(line);
      }});

      nodes.forEach((n) => {{
        const p = pos[n.id];
        const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
        g.style.cursor = "pointer";
        const c = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        c.setAttribute("cx", p.x); c.setAttribute("cy", p.y); c.setAttribute("r", "12");
        c.setAttribute("fill", colors[n.type] || "#89b4fa");
        c.setAttribute("stroke", "#11111b"); c.setAttribute("stroke-width", "2");
        const t = document.createElementNS("http://www.w3.org/2000/svg", "text");
        t.setAttribute("x", p.x); t.setAttribute("y", p.y + 24);
        t.setAttribute("text-anchor", "middle");
        t.setAttribute("class", "node-label");
        t.textContent = (n.label || "").slice(0, 22);
        g.appendChild(c); g.appendChild(t);
        g.addEventListener("click", () => {{
          inspector.textContent = `[${{n.type}}] ${{n.label}} — ${{n.meta || "No extra metadata"}}`;
        }});
        svg.appendChild(g);
      }});
    }})();
  </script>
</body>
</html>
"""

"""JSON + HTML reporting.

``save_result`` is the modern entry point used by the CLI and the web
dashboard.  ``create_report`` is kept for backwards compatibility with
the original SOKHO Finder 0.2 command surface.
"""
from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

from .. import __version__
from ..models import (
    BLOCKED,
    ERROR,
    FOUND,
    INFO,
    NOT_FOUND,
    STATUS_LABELS,
    STATUS_ORDER,
    UNKNOWN,
    Finding,
    ScanResult,
)

SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")

STATUS_CLASS = {
    FOUND: "found",
    INFO: "info",
    BLOCKED: "blocked",
    UNKNOWN: "unknown",
    NOT_FOUND: "missing",
    ERROR: "error",
}


def sanitize(value: str) -> str:
    cleaned = SAFE_RE.sub("_", value.strip()).strip("._")
    return (cleaned or "target")[:80]


def _escape(value: object) -> str:
    return html.escape(str(value), quote=True)


CSS = """
:root{
  --bg:#080a12; --panel:#111527; --panel2:#151a30; --border:#262d4d;
  --text:#e8ebf7; --muted:#8b95b8; --accent:#9d7aff;
  --green:#43e6a0; --red:#ff647c; --yellow:#ffcc66; --blue:#5aa9ff; --grey:#7d87a8;
}
*{box-sizing:border-box}
body{margin:0;background:radial-gradient(1200px 600px at 15% -10%,#1b1440 0%,transparent 60%),var(--bg);color:var(--text);font-family:"Segoe UI",system-ui,-apple-system,sans-serif;line-height:1.5}
header{padding:28px 32px;border-bottom:1px solid var(--border);display:flex;align-items:baseline;gap:16px;flex-wrap:wrap}
.brand{font-weight:800;letter-spacing:.18em;font-size:18px}
.brand .logo{color:var(--accent)}
.sub{color:var(--muted);font-size:13px;letter-spacing:.08em;text-transform:uppercase}
main{max-width:1180px;margin:0 auto;padding:28px 24px 60px}
.target-card{background:linear-gradient(135deg,rgba(157,122,255,.14),rgba(17,21,39,.9));border:1px solid var(--border);border-radius:16px;padding:22px 26px;margin-bottom:20px}
.label{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.16em}
h1{margin:6px 0 8px;font-size:26px;word-break:break-all}
.meta{color:var(--muted);font-size:13px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin:20px 0}
.card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:14px 16px}
.card .n{font-size:24px;font-weight:700}
.card .k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.12em}
.card.found .n{color:var(--green)} .card.info .n{color:var(--blue)}
.card.blocked .n{color:var(--yellow)} .card.error .n{color:var(--red)}
.card.missing .n{color:var(--grey)}
h2{font-size:16px;letter-spacing:.06em;text-transform:uppercase;color:var(--accent);margin:30px 0 10px;display:flex;gap:10px;align-items:center}
h2 .count{color:var(--muted);font-size:12px;letter-spacing:0;text-transform:none}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:12px;overflow:hidden;font-size:13.5px}
th{text-align:left;padding:10px 14px;background:var(--panel2);color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.1em;font-weight:600}
td{padding:10px 14px;border-top:1px solid var(--border);vertical-align:top;word-break:break-word}
tr:hover td{background:rgba(157,122,255,.05)}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:.04em}
.pill.found{background:rgba(67,230,160,.12);color:var(--green)}
.pill.info{background:rgba(90,169,255,.12);color:var(--blue)}
.pill.blocked{background:rgba(255,204,102,.12);color:var(--yellow)}
.pill.unknown{background:rgba(125,135,168,.15);color:var(--grey)}
.pill.missing{background:rgba(125,135,168,.08);color:var(--grey)}
.pill.error{background:rgba(255,100,124,.12);color:var(--red)}
a{color:#a9c8ff;text-decoration:none}
a:hover{text-decoration:underline}
.platform{font-weight:600}
.detail{color:var(--muted)}
.meta-block{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px;margin:16px 0 4px}
.meta-block div{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:10px 12px;font-size:12.5px}
.meta-block b{display:block;color:var(--muted);font-size:10.5px;text-transform:uppercase;letter-spacing:.12em;margin-bottom:3px}
footer{max-width:1180px;margin:0 auto;padding:0 24px 40px;color:var(--muted);font-size:12px}
@media print{body{background:#fff;color:#111}header{border-color:#ddd}.card,table,.target-card,.meta-block div{background:#fff;border-color:#ddd}th{background:#f3f3f3;color:#444}.detail{color:#555}a{color:#0645ad}}
"""


def _meta_rows(meta: Dict[str, object]) -> str:
    if not meta:
        return ""
    rows = "".join(
        f"<div><b>{_escape(key)}</b>{_escape(value)}</div>"
        for key, value in meta.items()
        if value not in (None, "", [], {})
    )
    return f'<div class="meta-block">{rows}</div>' if rows else ""


def _table(findings) -> str:
    order = {status: index for index, status in enumerate(STATUS_ORDER)}
    ordered = sorted(findings, key=lambda item: (order.get(item.status, 99), item.platform.lower()))

    rows = []
    for finding in ordered:
        link = ""
        if finding.url:
            link = (
                f'<a href="{_escape(finding.url)}" target="_blank" rel="noopener noreferrer">'
                f"{_escape(finding.url)}</a>"
            )
        rows.append(
            "<tr>"
            f'<td><span class="pill {STATUS_CLASS.get(finding.status, "unknown")}">'
            f"{_escape(STATUS_LABELS.get(finding.status, finding.status))}</span></td>"
            f'<td class="platform">{_escape(finding.platform)}</td>'
            f'<td class="detail">{_escape(finding.detail)}</td>'
            f"<td>{link}</td>"
            "</tr>"
        )

    return (
        "<table><thead><tr><th>Status</th><th>Platform</th><th>Detail</th><th>Link</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def render_html(result: ScanResult) -> str:
    counts = result.counts
    cards = "".join(
        f'<div class="card {STATUS_CLASS.get(status, "unknown")}">'
        f'<div class="n">{counts.get(status, 0)}</div>'
        f'<div class="k">{_escape(STATUS_LABELS[status])}</div></div>'
        for status in STATUS_ORDER
    )

    sections = []
    for module, findings in result.by_module().items():
        sections.append(
            f"<h2>{_escape(module)} <span class=\"count\">{len(findings)} finding(s)</span></h2>"
            f"{_table(findings)}"
        )

    meta = dict(result.meta)
    meta.setdefault("version", __version__)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SOKHO Finder | {_escape(result.target)}</title>
<style>{CSS}</style>
</head>
<body>
<header>
  <div class="brand"><span class="logo">*</span> SOKHO FINDER</div>
  <div class="sub">OSINT intelligence report</div>
</header>
<main>
  <section class="target-card">
    <div class="label">Target</div>
    <h1>{_escape(result.target)}</h1>
    <div class="meta">kind: {_escape(result.kind)} | started: {_escape(result.started)} | duration: {result.duration:.1f}s</div>
  </section>
  <section class="cards">{cards}</section>
  {_meta_rows(meta)}
  {''.join(sections) if sections else '<p class="meta">No findings.</p>'}
</main>
<footer>Generated by SOKHO Finder v{_escape(__version__)} | use only on targets you are authorized to investigate.</footer>
</body>
</html>
"""


def save_result(
    result: ScanResult,
    reports_dir: Path = Path("reports"),
    json_path: Optional[Path] = None,
    html_path: Optional[Path] = None,
    no_report: bool = False,
) -> Dict[str, Optional[str]]:
    """Write JSON/HTML reports and return their paths."""

    if no_report and json_path is None and html_path is None:
        return {"json": None, "html": None}

    safe = sanitize(result.target)
    base = Path(reports_dir)
    if result.kind != "username":
        base = base / result.kind
    base = base / safe

    target_json = Path(json_path) if json_path else base / f"{safe}_report.json"
    target_html = Path(html_path) if html_path else base / f"{safe}_report.html"

    target_json.parent.mkdir(parents=True, exist_ok=True)
    target_html.parent.mkdir(parents=True, exist_ok=True)

    target_json.write_text(
        json.dumps(result.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    target_html.write_text(render_html(result), encoding="utf-8")

    return {"json": str(target_json), "html": str(target_html)}


# --------------------------------------------------------------------------
# Legacy report writer (SOKHO Finder 0.2 tool-summary format).
# --------------------------------------------------------------------------
def create_report(username: str, results: list, output_dir: Path) -> dict:
    """Create JSON and HTML reports for a legacy username scan."""

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).isoformat()

    report_data = {
        "application": "SOKHO Finder",
        "version": __version__,
        "username": username,
        "created_at": timestamp,
        "results": results,
        "summary": {
            "total_tools": len(results),
            "successful_tools": sum(1 for item in results if item.get("success")),
            "failed_tools": sum(1 for item in results if not item.get("success")),
        },
    }

    json_path = output_dir / f"{username}_report.json"
    html_path = output_dir / f"{username}_report.html"

    json_path.write_text(
        json.dumps(report_data, indent=4, ensure_ascii=False), encoding="utf-8"
    )

    results_html = ""
    for item in results:
        tool = html.escape(str(item.get("tool", "Unknown")))
        success = bool(item.get("success"))
        status = "SUCCESS" if success else "FAILED"
        status_class = "success" if success else "failed"
        details = html.escape(json.dumps(item, indent=2, ensure_ascii=False))
        results_html += f"""
        <section class="result">
            <h2>{tool}</h2>
            <span class="{status_class}">{status}</span>
            <pre>{details}</pre>
        </section>
        """

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SOKHO Finder Report</title>
<style>
    body {{ background:#090b16; color:#e6e6f0; font-family:Consolas,monospace; padding:30px; }}
    header {{ border-bottom:2px solid #9d7aff; padding-bottom:20px; }}
    h1, h2 {{ color:#9d7aff; }}
    .result {{ background:#14182a; border:1px solid #303653; border-radius:10px; padding:20px; margin-top:20px; }}
    .success {{ color:#43e6a0; }} .failed {{ color:#ff647c; }}
    pre {{ white-space:pre-wrap; overflow-wrap:anywhere; color:#b8c5e8; }}
    .meta {{ color:#8d9bbd; }}
</style>
</head>
<body>
<header><h1>SOKHO FINDER</h1><p>OSINT Intelligence Report</p></header>
<h2>Scan Information</h2>
<p>Username: <strong>{html.escape(username)}</strong></p>
<p class="meta">Created: {html.escape(timestamp)}</p>
<h2>Summary</h2>
<p>Total tools: {report_data["summary"]["total_tools"]}</p>
<p>Successful: {report_data["summary"]["successful_tools"]}</p>
<p>Failed: {report_data["summary"]["failed_tools"]}</p>
<h2>Tool Results</h2>
{results_html}
</body>
</html>
"""
    html_path.write_text(page, encoding="utf-8")

    return {
        "json_report": str(json_path),
        "html_report": str(html_path),
        "report_data": report_data,
    }

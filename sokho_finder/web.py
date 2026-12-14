"""Local web dashboard for SOKHO Finder (stdlib HTTP server, no Flask).

Run ``sokho serve`` and open http://127.0.0.1:8765
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict

from rich.console import Console

from .core.engine import Engine
from .core.reporter import CSS
from .core.scan import KINDS, detect_kind, run_scan

console = Console()

_CONFIG: Dict[str, Any] = {"timeout": 10.0, "workers": 24}


PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SOKHO Finder | dashboard</title>
<style>
__CSS__
body{padding:0}
.wrap{max-width:1180px;margin:0 auto;padding:0 24px 60px}
header{padding:26px 0 18px;border-bottom:1px solid var(--border);margin-bottom:22px}
.form{display:flex;gap:10px;flex-wrap:wrap;margin:22px 0 8px}
.form input,.form select{background:var(--panel);border:1px solid var(--border);color:var(--text);
  padding:12px 14px;border-radius:10px;font-size:14px;font-family:inherit}
.form input{flex:1;min-width:260px}
.form input:focus,.form select:focus{outline:none;border-color:var(--accent)}
.form button{background:linear-gradient(135deg,#9d7aff,#6d4bff);border:0;color:#0b0716;
  font-weight:800;padding:12px 22px;border-radius:10px;cursor:pointer;letter-spacing:.04em}
.form button:disabled{opacity:.55;cursor:progress}
.hint{color:var(--muted);font-size:12.5px}
.status{margin:14px 0;color:var(--muted);font-size:13px}
.error{background:rgba(255,100,124,.12);border:1px solid rgba(255,100,124,.35);
  color:#ffb3c0;padding:12px 14px;border-radius:10px;margin:14px 0;font-size:13.5px}
.spinner{display:inline-block;width:14px;height:14px;border:2px solid rgba(157,122,255,.3);
  border-top-color:var(--accent);border-radius:50%;animation:spin .7s linear infinite;vertical-align:-2px}
@keyframes spin{to{transform:rotate(360deg)}}
.actions{display:flex;gap:10px;margin:18px 0}
.actions button{background:var(--panel2);border:1px solid var(--border);color:var(--text);
  padding:9px 14px;border-radius:9px;cursor:pointer;font-size:12.5px}
.actions button:hover{border-color:var(--accent)}
.hidden{display:none}
</style>
</head>
<body>
<header>
  <div class="brand"><span class="logo">*</span> SOKHO FINDER</div>
  <div class="sub">local OSINT dashboard | username / email / domain / ip / phone / file</div>
</header>
<div class="wrap">
  <form class="form" id="form" autocomplete="off">
    <input id="target" placeholder="username, email, domain, IP, phone or file path..." spellcheck="false">
    <select id="kind">
      <option value="auto">auto-detect</option>
      <option value="username">username</option>
      <option value="email">email</option>
      <option value="domain">domain</option>
      <option value="ip">ip</option>
      <option value="phone">phone</option>
      <option value="file">file</option>
    </select>
    <button id="go" type="submit">Scan</button>
  </form>
  <div class="hint">Runs the native engine. Use the CLI (<code>sokho scan &lt;target&gt; -x all</code>) to add Sherlock, Maigret, holehe and friends.</div>
  <div class="status" id="status"></div>
  <div id="error" class="error hidden"></div>
  <div id="out"></div>
</div>
<script>
const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const COLORS = {found:'green', info:'blue', blocked:'yellow', unknown:'dim', not_found:'missing', error:'error'};
let LAST = null;

$('form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const target = $('target').value.trim();
  if (!target) return;
  const kind = $('kind').value;

  $('go').disabled = true;
  $('error').classList.add('hidden');
  $('out').innerHTML = '';
  $('status').innerHTML = '<span class="spinner"></span> scanning ' + esc(target) + '...';

  try {
    const response = await fetch('/api/scan', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({target, kind})
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || response.statusText);
    LAST = data;
    render(data);
    $('status').textContent = data.kind + ' scan finished in ' + data.duration_seconds + 's';
  } catch (err) {
    $('error').textContent = 'Scan failed: ' + err.message;
    $('error').classList.remove('hidden');
    $('status').textContent = '';
  } finally {
    $('go').disabled = false;
  }
});

function render(result) {
  const counts = result.counts || {};
  const order = ['found','info','blocked','unknown','not_found','error'];
  const labels = {found:'found', info:'info', blocked:'blocked', unknown:'unknown', not_found:'not found', error:'error'};
  let html = '<section class="target-card"><div class="label">Target</div><h1>' + esc(result.target) +
    '</h1><div class="meta">kind: ' + esc(result.kind) + ' | ' + esc(result.started) +
    ' | ' + result.duration_seconds + 's</div></section>';

  html += '<section class="cards">';
  for (const status of order) {
    html += '<div class="card ' + (status === 'not_found' ? 'missing' : status) + '">' +
      '<div class="n">' + (counts[status] || 0) + '</div><div class="k">' + labels[status] + '</div></div>';
  }
  html += '</section>';

  html += '<div class="actions"><button id="download">Download JSON</button></div>';

  const groups = {};
  for (const finding of result.findings || []) {
    (groups[finding.module] = groups[finding.module] || []).push(finding);
  }

  for (const module of Object.keys(groups)) {
    html += '<h2>' + esc(module) + ' <span class="count">' + groups[module].length + ' finding(s)</span></h2>';
    html += '<table><thead><tr><th>Status</th><th>Platform</th><th>Detail</th><th>Link</th></tr></thead><tbody>';
    for (const finding of groups[module]) {
      const cls = COLORS[finding.status] || 'unknown';
      const link = finding.url ? '<a href="' + esc(finding.url) + '" target="_blank" rel="noopener noreferrer">' + esc(finding.url) + '</a>' : '';
      html += '<tr><td><span class="pill ' + cls + '">' + esc(labels[finding.status] || finding.status) +
        '</span></td><td class="platform">' + esc(finding.platform) + '</td><td class="detail">' +
        esc(finding.detail) + '</td><td>' + link + '</td></tr>';
    }
    html += '</tbody></table>';
  }

  $('out').innerHTML = html;
  $('download').addEventListener('click', () => {
    const blob = new Blob([JSON.stringify(LAST, null, 2)], {type: 'application/json'});
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'sokho-' + LAST.kind + '-' + LAST.target.replace(/[^A-Za-z0-9._-]+/g, '_') + '.json';
    anchor.click();
    URL.revokeObjectURL(url);
  });
}
</script>
</body>
</html>
"""


def _scan(target: str, kind: str):
    engine = Engine(
        timeout=float(_CONFIG["timeout"]),
        workers=int(_CONFIG["workers"]),
        quiet=True,
        verbose=False,
    )
    run_scan(target, kind, engine)
    return engine.finish(kind, target, meta={"interface": "web"})


class Handler(BaseHTTPRequestHandler):
    server_version = "SokhoFinder"

    def _send(self, status: int, body: str, content_type: str = "application/json; charset=utf-8") -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def _json(self, status: int, data: Dict[str, Any]) -> None:
        self._send(status, json.dumps(data, ensure_ascii=False))

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        if self.path in ("/", "/index.html"):
            self._send(200, PAGE.replace("__CSS__", CSS), "text/html; charset=utf-8")
        elif self.path == "/api/health":
            self._json(200, {"ok": True, "kinds": list(KINDS)})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        if self.path != "/api/scan":
            self._json(404, {"error": "not found"})
            return

        try:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, TypeError):
            self._json(400, {"error": "invalid JSON body"})
            return

        target = str(payload.get("target", "")).strip()
        kind = str(payload.get("kind", "auto")).strip().lower()

        if not target:
            self._json(400, {"error": "target is required"})
            return
        if kind in ("", "auto"):
            kind = detect_kind(target)
        if kind not in KINDS:
            self._json(400, {"error": f"unknown kind '{kind}'"})
            return

        try:
            result = _scan(target, kind)
        except Exception as exc:  # pragma: no cover - surfaced to the UI
            self._json(500, {"error": str(exc)})
            return

        self._json(200, result.to_dict())

    def log_message(self, fmt: str, *args: Any) -> None:
        console.print(f"[dim]{self.address_string()} | {fmt % args}[/dim]")


def serve(host: str = "127.0.0.1", port: int = 8765, timeout: float = 10.0, workers: int = 24) -> None:
    _CONFIG["timeout"] = timeout
    _CONFIG["workers"] = workers

    server = ThreadingHTTPServer((host, port), Handler)
    console.print(
        f"[bold magenta]SOKHO FINDER[/bold magenta] web dashboard -> "
        f"[cyan]http://{host}:{port}[/cyan]"
    )
    console.print("[dim]press Ctrl+C to stop[/dim]")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console.print("\n[dim]stopping...[/dim]")
    finally:
        server.server_close()

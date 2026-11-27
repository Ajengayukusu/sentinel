"""Live monitoring dashboard — the public face of Sentinel.

A read-only status page served locally (stdlib http.server, no deps) that
shows the running run straight from the trace file: current step, tool
calls, risk findings, cost, and the kill-switch state. Dark, dense,
Linear/Vercel-grade styling; every line on screen is real information —
no filler text.

Endpoints:
  GET  /            dashboard
  GET  /api/state   latest trace events as JSON
  POST /api/stop    engage the kill switch (writes the STOP file)
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import killswitch
from .trace import Trace

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel — Live Monitor</title>
<style>
:root{--bg:#0a0a0b;--panel:#111113;--panel2:#18181b;--line:#26262a;--text:#fafafa;
--muted:#a1a1aa;--green:#22c55e;--amber:#f59e0b;--red:#ef4444;--blue:#60a5fa;
--violet:#a78bfa;--mono:ui-monospace,'SF Mono',Menlo,Consolas,monospace}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:Inter,-apple-system,'Segoe UI',sans-serif;
font-size:14px;line-height:1.5}
header{display:flex;align-items:center;gap:12px;padding:16px 24px;border-bottom:1px solid var(--line)}
.logo{width:28px;height:28px;border-radius:8px;background:linear-gradient(135deg,#22c55e,#0ea5e9);
display:flex;align-items:center;justify-content:center;font-weight:800;color:#04121a;font-size:15px}
h1{font-size:16px;font-weight:650;letter-spacing:-.01em}
.sub{color:var(--muted);font-size:12px}
.pulse{width:8px;height:8px;border-radius:50%;background:var(--green);margin-left:auto;
box-shadow:0 0 0 0 rgba(34,197,94,.5);animation:p 2s infinite}
@keyframes p{70%{box-shadow:0 0 0 7px rgba(34,197,94,0)}100%{box-shadow:0 0 0 0 rgba(34,197,94,0)}}
#stopBtn{margin-left:12px;background:#1f1214;color:#fca5a5;border:1px solid #7f1d1d;border-radius:8px;
padding:7px 14px;font-weight:600;cursor:pointer;font-size:13px}
#stopBtn:hover{background:#7f1d1d;color:#fff}
#stopBtn:disabled{opacity:.5;cursor:default}
main{max-width:1060px;margin:0 auto;padding:20px 24px 40px}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:16px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.card .k{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
.card .v{font-size:22px;font-weight:700;margin-top:4px;letter-spacing:-.02em}
.card .v small{font-size:12px;color:var(--muted);font-weight:500}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600}
.low{background:rgba(34,197,94,.14);color:#4ade80}
.medium{background:rgba(245,158,11,.14);color:#fbbf24}
.high{background:rgba(239,68,68,.14);color:#f87171}
.critical{background:#7f1d1d;color:#fecaca}
section{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin-bottom:16px}
h2{font-size:13px;font-weight:650;margin-bottom:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.07em}
#timeline{list-style:none}
#timeline li{display:flex;gap:12px;padding:7px 0;border-bottom:1px solid var(--line);font-size:13px}
#timeline li:last-child{border-bottom:0}
#timeline .t{color:var(--muted);font-family:var(--mono);font-size:12px;min-width:64px}
#timeline .tag{font-family:var(--mono);font-size:11px;padding:1px 7px;border-radius:6px;height:fit-content;
background:var(--panel2);border:1px solid var(--line);color:var(--muted);min-width:86px;text-align:center}
#timeline .tag.decision{color:var(--blue);border-color:#1e3a5f}
#timeline .tag.tool_call{color:var(--violet);border-color:#3b2d63}
#timeline .tag.refusal,#timeline .tag.error{color:var(--red);border-color:#5b1d1d}
#timeline .tag.verdict{color:var(--green);border-color:#14532d}
#findings li{padding:8px 0;border-bottom:1px solid var(--line);list-style:none;font-size:13px}
#findings li:last-child{border-bottom:0}
.empty{color:var(--muted);font-size:13px}
footer{color:var(--muted);font-size:12px;text-align:center;padding:8px}
@media(max-width:700px){.cards{grid-template-columns:repeat(2,1fr)}}
</style></head><body>
<header><div class="logo">S</div><div><h1>Sentinel</h1><div class="sub">Live run monitor — PR guardian</div></div>
<span class="pulse" id="pulse"></span><span class="sub" id="runId">no run yet</span>
<button id="stopBtn" onclick="stopRun()">Stop run</button></header>
<main>
<div class="cards">
<div class="card"><div class="k">Risk</div><div class="v" id="risk">—</div></div>
<div class="card"><div class="k">Findings</div><div class="v" id="findingsCount">0</div></div>
<div class="card"><div class="k">Tool calls</div><div class="v" id="toolCalls">0</div></div>
<div class="card"><div class="k">Kill switch</div><div class="v" id="kill">Armed</div></div>
</div>
<section><h2>Findings</h2><ul id="findings"><li class="empty">No findings yet.</li></ul></section>
<section><h2>Trace — live</h2><ul id="timeline"><li class="empty">Waiting for a run… start one with <code>sentinel run &lt;owner/repo&gt; &lt;pr&gt;</code></li></ul></section>
</main>
<footer>Sentinel · Agentware Track T5 · every line above is live data from the trace file</footer>
<script>
let lastN=0;
async function stopRun(){
  if(!confirm('Stop the running agent now?')) return;
  await fetch('/api/stop',{method:'POST'});
  document.getElementById('stopBtn').disabled=true;
  document.getElementById('stopBtn').textContent='Stopping…';
}
async function tick(){
  try{
    const r=await fetch('/api/state'); const s=await r.json();
    document.getElementById('runId').textContent=s.run_id?('run '+s.run_id):'no run yet';
    document.getElementById('kill').innerHTML=s.kill_engaged?'<span class="badge critical">ENGAGED</span>':'<span class="badge low">Armed</span>';
    const evs=s.events||[];
    document.getElementById('toolCalls').textContent=evs.filter(e=>e.kind==='tool_call').length;
    const verdict=evs.filter(e=>e.kind==='verdict').pop();
    const risk=(verdict&&verdict.data&&verdict.data.risk)||'—';
    document.getElementById('risk').innerHTML=risk==='—'?'—':'<span class="badge '+risk+'">'+risk.toUpperCase()+'</span>';
    const findings=(verdict&&verdict.data)?(verdict.data.findings||0):0;
    document.getElementById('findingsCount').textContent=findings;
    const tl=document.getElementById('timeline');
    if(evs.length){
      tl.innerHTML=evs.slice(-40).map(e=>'<li><span class="t">'+(e.elapsed_s||0).toFixed(1)+'s</span><span class="tag '+e.kind+'">'+e.kind+'</span><span><b>'+e.step+'</b> — '+escapeHtml(e.detail||'')+'</span></li>').join('');
    }
    const fl=document.getElementById('findings');
    const fEvs=evs.filter(e=>e.kind==='tool_result'&&e.data&&e.data.tool==='model.review');
    if(fEvs.length){ fl.innerHTML='<li>'+escapeHtml(fEvs[fEvs.length-1].detail||'')+'</li>'; }
  }catch(e){}
  setTimeout(tick,1500);
}
function escapeHtml(s){return s.replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
tick();
</script></body></html>
"""


def make_handler(trace_dir: Path, stop_file: Path):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep stdout clean
            pass

        def _send(self, status: int, body: bytes, ctype: str):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/":
                self._send(200, DASHBOARD_HTML.encode(), "text/html; charset=utf-8")
            elif self.path == "/api/state":
                state = Trace.load_latest(trace_dir)
                state["kill_engaged"] = killswitch.is_engaged(stop_file)
                self._send(200, json.dumps(state).encode(), "application/json")
            else:
                self._send(404, b"not found", "text/plain")

        def do_POST(self):
            if self.path == "/api/stop":
                killswitch.engage(stop_file)
                self._send(200, b'{"stopped": true}', "application/json")
            else:
                self._send(404, b"not found", "text/plain")

    return Handler


def serve(trace_dir: Path, stop_file: Path, host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), make_handler(trace_dir, stop_file))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server

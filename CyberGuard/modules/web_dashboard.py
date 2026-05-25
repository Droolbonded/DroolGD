"""
DroolGD – Flask Web Dashboard
Provides a REST API and serves a real-time web UI for monitoring.
"""

import os
import json
import threading
from flask import Flask, jsonify, render_template_string, request, abort
from flask_cors import CORS

from .utils import CONFIG, logger, get_db_connection, now_str, BASE_DIR
from .dashboard import get_system_metrics, compute_threat_level, get_recent_scans

WEB_CFG = CONFIG.get("web_dashboard", {})

WEB_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>DroolGD – Live Dashboard</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Segoe UI', system-ui, sans-serif; background: #0f172a; color: #e2e8f0; }
  nav  { background: #1e293b; padding: 14px 24px; display: flex; align-items: center; gap: 16px;
         border-bottom: 1px solid #334155; position: sticky; top: 0; z-index: 10; }
  nav h1 { color: #60a5fa; font-size: 1.2rem; font-weight: 700; }
  nav .badge { padding: 4px 12px; border-radius: 9999px; font-size: 0.8rem; font-weight: 600; transition: background .3s, color .3s; }
  .safe     { background:#14532d; color:#4ade80; }
  .warning  { background:#422006; color:#fbbf24; }
  .critical { background:#450a0a; color:#f87171; }
  main { padding: 24px; max-width: 1400px; margin: 0 auto; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }
  .card { background: #1e293b; border-radius: 12px; padding: 20px; }
  .card-label { font-size: 0.72rem; color: #64748b; text-transform: uppercase; letter-spacing: .06em; margin-bottom: 6px; }
  .card-value { font-size: 2rem; font-weight: 700; line-height: 1; transition: color .3s; }
  .card-sub   { font-size: 0.8rem; color: #94a3b8; margin-top: 4px; }
  .bar-wrap { background: #334155; border-radius: 4px; height: 6px; margin-top: 10px; overflow: hidden; }
  .bar { height: 100%; border-radius: 4px; transition: width .6s ease, background .3s; }
  table { width: 100%; border-collapse: collapse; font-size: 0.85rem; background: #1e293b;
          border-radius: 10px; overflow: hidden; }
  th { background: #0f172a; color: #64748b; text-align: left; padding: 10px 14px;
       font-size: 0.75rem; text-transform: uppercase; letter-spacing: .05em; }
  td { padding: 9px 14px; border-top: 1px solid #334155; }
  tr:hover td { background: #1e293b88; }
  h2 { font-size: 0.95rem; color: #94a3b8; margin-bottom: 12px; text-transform: uppercase; letter-spacing: .06em; }
  .section { margin-bottom: 28px; }
  .ts { color: #475569; font-size: 0.8rem; margin-left: auto; }
  .dot { display: inline-block; width: 7px; height: 7px; border-radius: 50%; background: #22c55e;
         margin-right: 6px; animation: pulse 2s infinite; }
  @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.4} }
  .lv-safe     { color: #4ade80; }
  .lv-warning  { color: #fbbf24; }
  .lv-critical { color: #f87171; font-weight: 600; }
  .scan-btn { background: #2563eb; color: #fff; border: none; padding: 6px 16px; border-radius: 8px;
              font-size: 0.82rem; cursor: pointer; transition: background .2s; }
  .scan-btn:hover { background: #1d4ed8; }
  .scan-btn:disabled { background: #334155; color: #64748b; cursor: not-allowed; }
</style>
</head>
<body>
<nav>
  <h1>🛡 DroolGD</h1>
  <span id="threat-badge" class="badge safe">🟢 SAFE</span>
  <button class="scan-btn" id="scan-btn" onclick="triggerScan()">▶ Run Scan</button>
  <span class="ts"><span class="dot"></span>Live &nbsp;|&nbsp; <span id="ts">–</span></span>
</nav>
<main>
  <div class="grid">
    <div class="card">
      <div class="card-label">CPU</div>
      <div class="card-value" id="cpu-val">–</div>
      <div class="card-sub" id="cpu-sub">– cores</div>
      <div class="bar-wrap"><div class="bar" id="cpu-bar" style="width:0%"></div></div>
    </div>
    <div class="card">
      <div class="card-label">Memory</div>
      <div class="card-value" id="mem-val">–</div>
      <div class="card-sub" id="mem-sub">– / –</div>
      <div class="bar-wrap"><div class="bar" id="mem-bar" style="width:0%"></div></div>
    </div>
    <div class="card">
      <div class="card-label">Disk</div>
      <div class="card-value" id="disk-val">–</div>
      <div class="card-sub" id="disk-sub">– / –</div>
      <div class="bar-wrap"><div class="bar" id="disk-bar" style="width:0%"></div></div>
    </div>
    <div class="card">
      <div class="card-label">Processes</div>
      <div class="card-value" id="proc-val">–</div>
      <div class="card-sub">Running</div>
    </div>
    <div class="card">
      <div class="card-label">Uptime</div>
      <div class="card-value" id="uptime-val" style="font-size:1.1rem">–</div>
      <div class="card-sub" id="host-val">–</div>
    </div>
    <div class="card">
      <div class="card-label">Network ↑↓</div>
      <div class="card-value" id="net-sent" style="font-size:1rem">–</div>
      <div class="card-sub" id="net-recv">–</div>
    </div>
  </div>

  <div class="section">
    <h2>Scan History</h2>
    <table>
      <thead><tr><th>Time</th><th>Type</th><th>Findings</th><th>Level</th><th>Summary</th></tr></thead>
      <tbody id="scans-body"><tr><td colspan="5" style="color:#475569;text-align:center">Loading…</td></tr></tbody>
    </table>
  </div>

  <div class="section">
    <h2>Recent Alerts</h2>
    <table>
      <thead><tr><th>Time</th><th>Severity</th><th>Category</th><th>Message</th></tr></thead>
      <tbody id="alerts-body"><tr><td colspan="4" style="color:#475569;text-align:center">Loading…</td></tr></tbody>
    </table>
  </div>
</main>

<script>
function fmtBytes(b) {
  if (b >= 1e9) return (b/1e9).toFixed(1)+' GB';
  if (b >= 1e6) return (b/1e6).toFixed(1)+' MB';
  if (b >= 1e3) return (b/1e3).toFixed(1)+' KB';
  return b+' B';
}
function barColor(pct) {
  if (pct > 85) return '#ef4444';
  if (pct > 70) return '#f59e0b';
  return '#22c55e';
}
function valColor(pct) { return barColor(pct); }

function updateMetrics() {
  fetch('/api/metrics').then(r => r.json()).then(m => {
    const cpu  = m.cpu.percent;
    const mem  = m.memory.percent;
    const disk = m.disk.percent;

    document.getElementById('cpu-val').textContent  = cpu.toFixed(1)+'%';
    document.getElementById('cpu-val').style.color  = valColor(cpu);
    document.getElementById('cpu-sub').textContent  = m.cpu.count+' cores';
    const cpuBar = document.getElementById('cpu-bar');
    cpuBar.style.width      = cpu+'%';
    cpuBar.style.background = barColor(cpu);

    document.getElementById('mem-val').textContent  = mem.toFixed(1)+'%';
    document.getElementById('mem-val').style.color  = valColor(mem);
    document.getElementById('mem-sub').textContent  = fmtBytes(m.memory.used)+' / '+fmtBytes(m.memory.total);
    const memBar = document.getElementById('mem-bar');
    memBar.style.width      = mem+'%';
    memBar.style.background = barColor(mem);

    document.getElementById('disk-val').textContent  = disk.toFixed(1)+'%';
    document.getElementById('disk-val').style.color  = valColor(disk);
    document.getElementById('disk-sub').textContent  = fmtBytes(m.disk.used)+' / '+fmtBytes(m.disk.total);
    const diskBar = document.getElementById('disk-bar');
    diskBar.style.width      = disk+'%';
    diskBar.style.background = barColor(disk);

    document.getElementById('proc-val').textContent   = m.system.process_count;
    document.getElementById('uptime-val').textContent = m.system.uptime;
    document.getElementById('host-val').textContent   = m.system.hostname;
    document.getElementById('net-sent').textContent   = '↑ '+fmtBytes(m.network.bytes_sent);
    document.getElementById('net-recv').textContent   = '↓ '+fmtBytes(m.network.bytes_recv);
    document.getElementById('ts').textContent         = m.timestamp.slice(11,19);
  }).catch(() => {});
}

function updateThreat() {
  fetch('/api/threat-level').then(r => r.json()).then(t => {
    const badge = document.getElementById('threat-badge');
    badge.textContent = t.icon+' '+t.level;
    badge.className   = 'badge '+t.level.toLowerCase();
  }).catch(() => {});
}

function updateScans() {
  fetch('/api/scans?limit=15').then(r => r.json()).then(rows => {
    const tb = document.getElementById('scans-body');
    if (!rows.length) { tb.innerHTML = '<tr><td colspan="5" style="color:#475569;text-align:center">No scans yet</td></tr>'; return; }
    tb.innerHTML = rows.map(s =>
      `<tr><td>${(s.timestamp||'').slice(0,19)}</td><td>${s.scan_type||''}</td><td>${s.findings_count||0}</td>
       <td class="lv-${(s.threat_level||'').toLowerCase()}">${s.threat_level||''}</td>
       <td>${(s.summary||'').slice(0,70)}</td></tr>`
    ).join('');
  }).catch(() => {});
}

function updateAlerts() {
  fetch('/api/alerts?limit=25').then(r => r.json()).then(rows => {
    const tb = document.getElementById('alerts-body');
    if (!rows.length) { tb.innerHTML = '<tr><td colspan="4" style="color:#475569;text-align:center">No alerts</td></tr>'; return; }
    tb.innerHTML = rows.map(a =>
      `<tr><td>${(a.timestamp||'').slice(0,19)}</td>
       <td class="lv-${(a.severity||'').toLowerCase()}">${a.severity||''}</td>
       <td>${a.category||''}</td><td>${(a.message||'').slice(0,80)}</td></tr>`
    ).join('');
  }).catch(() => {});
}

function triggerScan() {
  const btn = document.getElementById('scan-btn');
  btn.disabled = true;
  btn.textContent = '⏳ Scanning…';
  fetch('/api/scan/full', {method:'POST'}).then(() => {
    setTimeout(() => { btn.disabled = false; btn.textContent = '▶ Run Scan'; updateScans(); updateAlerts(); }, 8000);
  }).catch(() => { btn.disabled = false; btn.textContent = '▶ Run Scan'; });
}

function refresh() { updateMetrics(); updateThreat(); }
function refreshSlow() { updateScans(); updateAlerts(); }

refresh();
refreshSlow();
setInterval(refresh, 5000);
setInterval(refreshSlow, 15000);
</script>
</body>
</html>
"""


def _bar_cls(pct: float) -> str:
    if pct > 85: return "bar-red"
    if pct > 70: return "bar-yellow"
    return "bar-green"


def _val_color(pct: float) -> str:
    if pct > 85: return "#ef4444"
    if pct > 70: return "#f59e0b"
    return "#4ade80"


def create_app() -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)
    app.secret_key = WEB_CFG.get("secret_key", "droolGD-dev-key")
    CORS(app)

    from .utils import format_bytes

    @app.route("/")
    def index():
        return render_template_string(WEB_HTML)

    # ── REST API endpoints ────────────────────────────────────────────────

    @app.route("/api/metrics")
    def api_metrics():
        return jsonify(get_system_metrics())

    @app.route("/api/threat-level")
    def api_threat_level():
        m = get_system_metrics()
        level, icon = compute_threat_level(m)
        return jsonify({"level": level, "icon": icon, "timestamp": m["timestamp"]})

    @app.route("/api/processes")
    def api_processes():
        from .process_monitor import ProcessMonitor
        pm = ProcessMonitor()
        limit = min(int(request.args.get("limit", 25)), 100)
        procs = pm.get_top_processes("cpu", limit)
        safe_procs = [{k: v for k, v in p.items()
                       if k not in ("memory_info", "cmdline", "_net", "_disk")}
                      for p in procs]
        return jsonify(safe_procs)

    @app.route("/api/connections")
    def api_connections():
        from .network_monitor import NetworkMonitor
        nm = NetworkMonitor()
        conns = nm.get_connections()
        return jsonify(conns)

    @app.route("/api/scans")
    def api_scans():
        limit = min(int(request.args.get("limit", 50)), 200)
        return jsonify(get_recent_scans(limit))

    @app.route("/api/alerts")
    def api_alerts():
        limit = min(int(request.args.get("limit", 50)), 200)
        return jsonify(_get_alerts(limit))

    @app.route("/api/scan/full", methods=["POST"])
    def api_full_scan():
        """Trigger a full scan asynchronously."""
        def _run():
            from .process_monitor import ProcessMonitor
            from .network_monitor import NetworkMonitor
            from .malware_detector import MalwareDetector
            from .system_security import SystemSecurity
            ProcessMonitor().run_full_scan()
            NetworkMonitor().run_full_scan()
            MalwareDetector().run_full_scan()
            SystemSecurity().run_full_scan()
        t = threading.Thread(target=_run, daemon=True)
        t.start()
        return jsonify({"status": "started", "message": "Full scan triggered in background."})

    @app.route("/api/report/<fmt>", methods=["POST"])
    def api_generate_report(fmt: str):
        if fmt not in ("html", "pdf", "excel", "json"):
            abort(400, description="Invalid format. Use html/pdf/excel/json")
        from .dashboard import Dashboard
        d = Dashboard()
        path = d.generate_report(fmt)
        return jsonify({"path": path, "format": fmt})

    @app.route("/api/health")
    def api_health():
        return jsonify({"status": "ok", "app": "DroolGD", "version": "1.0.0"})

    return app


def _get_alerts(limit: int) -> list[dict]:
    try:
        conn = get_db_connection()
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []

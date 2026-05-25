"""
DroolGD – Dashboard & Reporting Module
Real-time system health dashboard, threat level indicator,
PDF/HTML/Excel report generation, and scan history viewer.
"""

import os
import json
import datetime
import platform
from colorama import Fore, Style

import psutil

from .utils import (
    CONFIG, logger, print_header, print_section,
    format_bytes, format_uptime, now_str, save_scan,
    get_recent_scans, BASE_DIR, IS_WINDOWS
)

REPORT_DIR = os.path.join(BASE_DIR, CONFIG.get("reporting", {}).get("output_dir", "reports"))


def _ensure_report_dir() -> str:
    os.makedirs(REPORT_DIR, exist_ok=True)
    return REPORT_DIR


# ─── System Metrics Collection ────────────────────────────────────────────────

def get_system_metrics() -> dict:
    """Collect comprehensive system health metrics."""
    cpu   = psutil.cpu_percent(interval=1)
    mem   = psutil.virtual_memory()
    disk  = psutil.disk_usage("/")
    boot  = psutil.boot_time()
    uptime_sec = datetime.datetime.now().timestamp() - boot
    net   = psutil.net_io_counters()
    procs = len(psutil.pids())

    try:
        temps = psutil.sensors_temperatures() if hasattr(psutil, "sensors_temperatures") else {}
    except Exception:
        temps = {}

    cpu_freq = psutil.cpu_freq()

    return {
        "cpu": {
            "percent":     cpu,
            "count":       psutil.cpu_count(logical=True),
            "physical":    psutil.cpu_count(logical=False),
            "freq_mhz":    cpu_freq.current if cpu_freq else 0,
            "freq_max":    cpu_freq.max    if cpu_freq else 0,
        },
        "memory": {
            "total":       mem.total,
            "available":   mem.available,
            "used":        mem.used,
            "percent":     mem.percent,
        },
        "disk": {
            "total":       disk.total,
            "used":        disk.used,
            "free":        disk.free,
            "percent":     disk.percent,
        },
        "network": {
            "bytes_sent":  net.bytes_sent,
            "bytes_recv":  net.bytes_recv,
            "packets_sent":net.packets_sent,
            "packets_recv":net.packets_recv,
        },
        "system": {
            "platform":    platform.system(),
            "release":     platform.release(),
            "hostname":    platform.node(),
            "uptime":      format_uptime(uptime_sec),
            "uptime_sec":  uptime_sec,
            "process_count": procs,
            "boot_time":   datetime.datetime.fromtimestamp(boot).strftime("%Y-%m-%d %H:%M:%S"),
        },
        "temperatures": {k: v[0].current for k, v in temps.items() if v},
        "timestamp": now_str(),
    }


def compute_threat_level(metrics: dict, findings: dict | None = None) -> tuple[str, str]:
    """Return (level, icon) based on metrics and optional findings."""
    cpu_pct  = metrics["cpu"]["percent"]
    mem_pct  = metrics["memory"]["percent"]
    disk_pct = metrics["disk"]["percent"]

    threats = 0
    if findings:
        if findings.get("suspicious_processes", 0) > 0: threats += 3
        if findings.get("malware_detected", 0) > 0:     threats += 5
        if findings.get("suspicious_connections", 0) > 0: threats += 2
        if findings.get("failed_logins", 0) > 0:        threats += 2

    if threats >= 5 or cpu_pct > 95 or mem_pct > 95 or disk_pct > 98:
        return "CRITICAL", "🔴"
    if threats >= 2 or cpu_pct > 80 or mem_pct > 85 or disk_pct > 90:
        return "WARNING", "🟡"
    return "SAFE", "🟢"


# ─── CLI Dashboard ─────────────────────────────────────────────────────────────

class Dashboard:
    """Renders system health and generates reports."""

    def __init__(self):
        self.metrics: dict = {}
        self.findings: dict = {}

    def display_live(self) -> None:
        """Print the real-time system health dashboard."""
        self.metrics = get_system_metrics()
        level, icon  = compute_threat_level(self.metrics, self.findings)

        print_header("DroolGD – SYSTEM HEALTH DASHBOARD")
        print(f"  {icon}  Threat Level: {self._level_color(level)}{level}{Style.RESET_ALL}")
        print(f"  Time:     {self.metrics['timestamp']}")
        print(f"  Host:     {self.metrics['system']['hostname']}  "
              f"({self.metrics['system']['platform']} {self.metrics['system']['release']})")
        print(f"  Uptime:   {self.metrics['system']['uptime']}")
        print(f"  Processes:{self.metrics['system']['process_count']}")

        print_section("CPU")
        cpu = self.metrics["cpu"]
        bar = self._bar(cpu["percent"])
        print(f"  Usage:    {bar} {cpu['percent']:.1f}%  "
              f"({cpu['physical']}P / {cpu['count']}L cores @ {cpu['freq_mhz']:.0f} MHz)")

        print_section("MEMORY")
        mem = self.metrics["memory"]
        bar = self._bar(mem["percent"])
        print(f"  Usage:    {bar} {mem['percent']:.1f}%")
        print(f"  Used:     {format_bytes(mem['used'])} / {format_bytes(mem['total'])}")
        print(f"  Free:     {format_bytes(mem['available'])}")

        print_section("DISK (/)")
        disk = self.metrics["disk"]
        bar  = self._bar(disk["percent"])
        print(f"  Usage:    {bar} {disk['percent']:.1f}%")
        print(f"  Used:     {format_bytes(disk['used'])} / {format_bytes(disk['total'])}")
        print(f"  Free:     {format_bytes(disk['free'])}")

        print_section("NETWORK (cumulative)")
        net = self.metrics["network"]
        print(f"  Sent:     {format_bytes(net['bytes_sent'])}  "
              f"({net['packets_sent']:,} packets)")
        print(f"  Received: {format_bytes(net['bytes_recv'])}  "
              f"({net['packets_recv']:,} packets)")

        if self.metrics.get("temperatures"):
            print_section("TEMPERATURES")
            for sensor, temp in self.metrics["temperatures"].items():
                color = Fore.RED if temp > 85 else (Fore.YELLOW if temp > 70 else Fore.GREEN)
                print(f"  {sensor}: {color}{temp:.1f}°C{Style.RESET_ALL}")

        print_section("RECENT SCAN HISTORY")
        scans = get_recent_scans(5)
        if scans:
            for s in scans:
                lv = s.get("threat_level","SAFE")
                ic = "🔴" if lv == "CRITICAL" else ("🟡" if lv == "WARNING" else "🟢")
                print(f"  {ic} [{s.get('timestamp','')[:19]}] {s.get('scan_type',''):<20} "
                      f"{s.get('findings_count',0)} findings")
        else:
            print(f"  {Fore.YELLOW}No scans recorded yet.{Style.RESET_ALL}")

        print()

    def _bar(self, pct: float, width: int = 25) -> str:
        filled = int(pct / 100 * width)
        color  = Fore.RED if pct > 90 else (Fore.YELLOW if pct > 75 else Fore.GREEN)
        bar    = color + "█" * filled + Fore.WHITE + "░" * (width - filled) + Style.RESET_ALL
        return f"[{bar}]"

    def _level_color(self, level: str) -> str:
        return {
            "CRITICAL": Fore.RED + Style.BRIGHT,
            "WARNING":  Fore.YELLOW,
            "SAFE":     Fore.GREEN,
        }.get(level, Fore.WHITE)

    # ── HTML Report ───────────────────────────────────────────────────────

    def generate_html_report(self, findings: dict | None = None) -> str:
        """Generate a self-contained HTML security report."""
        _ensure_report_dir()
        ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(REPORT_DIR, f"report_{ts}.html")
        m    = self.metrics or get_system_metrics()
        level, icon = compute_threat_level(m, findings)
        scans = get_recent_scans(20)

        level_color = {"SAFE": "#22c55e", "WARNING": "#f59e0b", "CRITICAL": "#ef4444"}.get(level, "#gray")

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>DroolGD Security Report – {ts}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0f172a; color: #e2e8f0; padding: 24px; }}
  h1 {{ color: #60a5fa; font-size: 1.8rem; margin-bottom: 4px; }}
  h2 {{ color: #94a3b8; font-size: 1.1rem; margin: 20px 0 8px; border-bottom: 1px solid #1e293b; padding-bottom: 4px; }}
  .header {{ display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 24px; }}
  .threat-badge {{ font-size: 1.5rem; font-weight: bold; color: {level_color}; padding: 8px 20px;
                   border: 2px solid {level_color}; border-radius: 8px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .card {{ background: #1e293b; border-radius: 10px; padding: 16px; }}
  .card-label {{ font-size: 0.75rem; color: #64748b; text-transform: uppercase; letter-spacing: .05em; }}
  .card-value {{ font-size: 1.6rem; font-weight: 700; color: #f1f5f9; margin: 4px 0; }}
  .card-sub {{ font-size: 0.8rem; color: #94a3b8; }}
  .bar-wrap {{ background: #334155; border-radius: 4px; height: 8px; margin-top: 8px; overflow: hidden; }}
  .bar {{ height: 100%; border-radius: 4px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
  th {{ background: #1e293b; color: #94a3b8; text-align: left; padding: 8px 12px; font-weight: 600; }}
  td {{ padding: 7px 12px; border-bottom: 1px solid #1e293b; }}
  tr:hover td {{ background: #1e293b44; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 9999px; font-size: 0.75rem; font-weight: 600; }}
  .badge-safe     {{ background:#14532d; color:#4ade80; }}
  .badge-warning  {{ background:#422006; color:#fbbf24; }}
  .badge-critical {{ background:#450a0a; color:#f87171; }}
  footer {{ margin-top: 32px; font-size: 0.75rem; color: #475569; text-align: center; }}
</style>
</head>
<body>
<div class="header">
  <div>
    <h1>🛡 DroolGD – Security Report</h1>
    <p style="color:#64748b; font-size:0.9rem;">Generated: {m['timestamp']}</p>
  </div>
  <div class="threat-badge">{icon} {level}</div>
</div>

<h2>System Overview</h2>
<div class="grid">
  <div class="card">
    <div class="card-label">Hostname</div>
    <div class="card-value" style="font-size:1.2rem">{m['system']['hostname']}</div>
    <div class="card-sub">{m['system']['platform']} {m['system']['release']}</div>
  </div>
  <div class="card">
    <div class="card-label">CPU Usage</div>
    <div class="card-value">{m['cpu']['percent']:.1f}%</div>
    <div class="card-sub">{m['cpu']['physical']} cores @ {m['cpu']['freq_mhz']:.0f} MHz</div>
    <div class="bar-wrap"><div class="bar" style="width:{m['cpu']['percent']}%; background:{'#ef4444' if m['cpu']['percent']>90 else '#f59e0b' if m['cpu']['percent']>75 else '#22c55e'}"></div></div>
  </div>
  <div class="card">
    <div class="card-label">Memory Usage</div>
    <div class="card-value">{m['memory']['percent']:.1f}%</div>
    <div class="card-sub">{format_bytes(m['memory']['used'])} / {format_bytes(m['memory']['total'])}</div>
    <div class="bar-wrap"><div class="bar" style="width:{m['memory']['percent']}%; background:{'#ef4444' if m['memory']['percent']>90 else '#f59e0b' if m['memory']['percent']>75 else '#22c55e'}"></div></div>
  </div>
  <div class="card">
    <div class="card-label">Disk Usage</div>
    <div class="card-value">{m['disk']['percent']:.1f}%</div>
    <div class="card-sub">{format_bytes(m['disk']['used'])} / {format_bytes(m['disk']['total'])}</div>
    <div class="bar-wrap"><div class="bar" style="width:{m['disk']['percent']}%; background:{'#ef4444' if m['disk']['percent']>90 else '#f59e0b' if m['disk']['percent']>75 else '#22c55e'}"></div></div>
  </div>
  <div class="card">
    <div class="card-label">Uptime</div>
    <div class="card-value" style="font-size:1.1rem">{m['system']['uptime']}</div>
    <div class="card-sub">Since {m['system']['boot_time']}</div>
  </div>
  <div class="card">
    <div class="card-label">Active Processes</div>
    <div class="card-value">{m['system']['process_count']}</div>
    <div class="card-sub">Running on this host</div>
  </div>
  <div class="card">
    <div class="card-label">Network TX/RX</div>
    <div class="card-value" style="font-size:1rem">↑ {format_bytes(m['network']['bytes_sent'])}</div>
    <div class="card-sub">↓ {format_bytes(m['network']['bytes_recv'])}</div>
  </div>
</div>

<h2>Scan History</h2>
<table>
<thead><tr><th>Time</th><th>Scan Type</th><th>Findings</th><th>Threat Level</th><th>Summary</th></tr></thead>
<tbody>
"""
        for s in scans:
            lv   = s.get("threat_level","SAFE")
            cls  = f"badge-{lv.lower()}"
            html += f"""  <tr>
    <td>{s.get('timestamp','')[:19]}</td>
    <td>{s.get('scan_type','')}</td>
    <td>{s.get('findings_count',0)}</td>
    <td><span class="badge {cls}">{lv}</span></td>
    <td>{(s.get('summary',''))[:70]}</td>
  </tr>\n"""

        html += """</tbody></table>
<footer>DroolGD Cybersecurity Analysis Platform &nbsp;|&nbsp; Report generated by DroolGD v1.0</footer>
</body></html>"""

        with open(path, "w") as f:
            f.write(html)
        return path

    # ── PDF Report ────────────────────────────────────────────────────────

    def generate_pdf_report(self, findings: dict | None = None) -> str:
        """Generate a PDF report using ReportLab."""
        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.lib import colors
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            from reportlab.lib.units import cm
        except ImportError:
            logger.error("ReportLab not installed. Run: pip install reportlab")
            return ""

        _ensure_report_dir()
        ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(REPORT_DIR, f"report_{ts}.pdf")
        m    = self.metrics or get_system_metrics()
        level, icon = compute_threat_level(m, findings)
        scans = get_recent_scans(20)

        doc  = SimpleDocTemplate(path, pagesize=A4, topMargin=1.5*cm, bottomMargin=1.5*cm)
        styles = getSampleStyleSheet()
        story = []

        title_style = ParagraphStyle("Title", parent=styles["Title"],
                                     fontSize=20, textColor=colors.HexColor("#1e40af"))
        story.append(Paragraph("🛡 DroolGD – Security Report", title_style))
        story.append(Paragraph(f"Generated: {m['timestamp']}", styles["Normal"]))
        story.append(Spacer(1, 12))

        level_color = {"SAFE": colors.green, "WARNING": colors.orange,
                       "CRITICAL": colors.red}.get(level, colors.gray)
        story.append(Paragraph(f"Threat Level: <b>{icon} {level}</b>",
                                ParagraphStyle("Level", parent=styles["Heading1"],
                                               textColor=level_color)))
        story.append(Spacer(1, 12))

        # System metrics table
        story.append(Paragraph("System Metrics", styles["Heading2"]))
        data = [
            ["Metric", "Value"],
            ["Hostname",       m["system"]["hostname"]],
            ["Platform",       f"{m['system']['platform']} {m['system']['release']}"],
            ["Uptime",         m["system"]["uptime"]],
            ["CPU Usage",      f"{m['cpu']['percent']:.1f}%"],
            ["Memory Usage",   f"{m['memory']['percent']:.1f}% ({format_bytes(m['memory']['used'])} / {format_bytes(m['memory']['total'])})"],
            ["Disk Usage",     f"{m['disk']['percent']:.1f}% ({format_bytes(m['disk']['used'])} / {format_bytes(m['disk']['total'])})"],
            ["Processes",      str(m["system"]["process_count"])],
            ["Net Sent/Recv",  f"{format_bytes(m['network']['bytes_sent'])} / {format_bytes(m['network']['bytes_recv'])}"],
        ]
        tbl = Table(data, colWidths=[6*cm, 10*cm])
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a5f")),
            ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
            ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.white]),
            ("GRID",       (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("FONTSIZE",   (0, 0), (-1, -1), 10),
            ("PADDING",    (0, 0), (-1, -1), 5),
        ]))
        story.append(tbl)
        story.append(Spacer(1, 16))

        # Scan history table
        if scans:
            story.append(Paragraph("Scan History", styles["Heading2"]))
            scan_data = [["Time", "Type", "Findings", "Level"]]
            for s in scans[:15]:
                scan_data.append([
                    s.get("timestamp","")[:19],
                    s.get("scan_type",""),
                    str(s.get("findings_count",0)),
                    s.get("threat_level",""),
                ])
            scan_tbl = Table(scan_data, colWidths=[5*cm, 5*cm, 3*cm, 3.5*cm])
            scan_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a5f")),
                ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
                ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.white]),
                ("GRID",       (0, 0), (-1, -1), 0.5, colors.lightgrey),
                ("FONTSIZE",   (0, 0), (-1, -1), 9),
                ("PADDING",    (0, 0), (-1, -1), 4),
            ]))
            story.append(scan_tbl)

        story.append(Spacer(1, 20))
        story.append(Paragraph(
            "Generated by DroolGD Cybersecurity Analysis Platform v1.0",
            ParagraphStyle("Footer", parent=styles["Normal"],
                           textColor=colors.grey, fontSize=8)
        ))

        doc.build(story)
        return path

    # ── Excel Report ──────────────────────────────────────────────────────

    def generate_excel_report(self, findings: dict | None = None) -> str:
        """Generate an Excel workbook report."""
        try:
            import openpyxl
            from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
            from openpyxl.utils import get_column_letter
        except ImportError:
            logger.error("openpyxl not installed.")
            return ""

        _ensure_report_dir()
        ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(REPORT_DIR, f"report_{ts}.xlsx")
        m    = self.metrics or get_system_metrics()
        scans = get_recent_scans(50)

        wb = openpyxl.Workbook()

        # ── Sheet 1: Summary ──────────────────────────────────────────────
        ws = wb.active
        ws.title = "Summary"
        header_fill = PatternFill("solid", fgColor="1e3a5f")
        header_font = Font(color="FFFFFF", bold=True)

        ws["A1"] = "DroolGD Security Report"
        ws["A1"].font = Font(bold=True, size=14, color="1e40af")
        ws["A2"] = f"Generated: {m['timestamp']}"
        ws.append([])
        ws.append(["Metric", "Value"])
        for cell in ws[4]:
            cell.fill = header_fill
            cell.font = header_font

        rows = [
            ("Hostname",      m["system"]["hostname"]),
            ("Platform",      f"{m['system']['platform']} {m['system']['release']}"),
            ("Uptime",        m["system"]["uptime"]),
            ("CPU Usage",     f"{m['cpu']['percent']:.1f}%"),
            ("Memory Usage",  f"{m['memory']['percent']:.1f}%"),
            ("Disk Usage",    f"{m['disk']['percent']:.1f}%"),
            ("Process Count", m["system"]["process_count"]),
            ("Net Sent",      format_bytes(m["network"]["bytes_sent"])),
            ("Net Recv",      format_bytes(m["network"]["bytes_recv"])),
        ]
        for row in rows:
            ws.append(row)

        ws.column_dimensions["A"].width = 22
        ws.column_dimensions["B"].width = 35

        # ── Sheet 2: Scan History ─────────────────────────────────────────
        ws2 = wb.create_sheet("Scan History")
        ws2.append(["ID", "Timestamp", "Scan Type", "Findings", "Threat Level", "Summary"])
        for cell in ws2[1]:
            cell.fill = header_fill
            cell.font = header_font
        for s in scans:
            ws2.append([
                s.get("id"), s.get("timestamp"), s.get("scan_type"),
                s.get("findings_count"), s.get("threat_level"), s.get("summary"),
            ])
        for col in ["A","B","C","D","E","F"]:
            ws2.column_dimensions[col].width = 18

        wb.save(path)
        return path

    # ── Convenience ───────────────────────────────────────────────────────

    def generate_report(self, fmt: str = "html", findings: dict | None = None) -> str:
        """Generate a report in the specified format (html/pdf/excel/json)."""
        self.metrics = get_system_metrics()
        if fmt == "pdf":
            path = self.generate_pdf_report(findings)
        elif fmt in ("excel", "xlsx"):
            path = self.generate_excel_report(findings)
        elif fmt == "json":
            path = self._generate_json_report(findings)
        else:
            path = self.generate_html_report(findings)

        if path:
            print(f"\n{Fore.GREEN}✓ Report saved: {path}{Style.RESET_ALL}")
        return path

    def _generate_json_report(self, findings: dict | None = None) -> str:
        _ensure_report_dir()
        ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(REPORT_DIR, f"report_{ts}.json")
        m    = self.metrics or get_system_metrics()
        level, icon = compute_threat_level(m, findings)
        data = {
            "generated":    m["timestamp"],
            "threat_level": level,
            "metrics":      m,
            "findings":     findings or {},
            "scan_history": get_recent_scans(50),
        }
        with open(path, "w") as f:
            json.dump(data, f, indent=2, default=str)
        return path

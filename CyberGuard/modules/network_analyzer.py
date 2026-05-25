"""
DroolGD – Network Traffic Analyzer Module
Bandwidth monitoring, connection history, traffic pattern analysis,
bandwidth-heavy app identification, and optional packet inspection.
"""

import time
import threading
import datetime
from collections import defaultdict
from tabulate import tabulate
from colorama import Fore, Style
import psutil

from .utils import (
    CONFIG, logger, print_header, print_section,
    format_bytes, now_str, save_scan, save_alert, get_db_connection
)


class NetworkAnalyzer:
    """Monitors bandwidth, traffic patterns, and stores connection history."""

    def __init__(self):
        self._monitoring = False
        self._thread: threading.Thread | None = None
        self.history: list[dict] = []
        self._last_io = None
        self._last_time = None

    # ── Bandwidth Snapshot ────────────────────────────────────────────────

    def get_bandwidth_snapshot(self, interval: float = 1.0) -> dict:
        """Measure upload/download speed over `interval` seconds."""
        c1 = psutil.net_io_counters()
        t1 = time.time()
        time.sleep(interval)
        c2 = psutil.net_io_counters()
        t2 = time.time()
        elapsed = t2 - t1
        upload   = (c2.bytes_sent - c1.bytes_sent) / elapsed
        download = (c2.bytes_recv - c1.bytes_recv) / elapsed
        return {
            "timestamp":  now_str(),
            "upload_bps": upload,
            "download_bps": download,
            "upload_str":   format_bytes(upload) + "/s",
            "download_str": format_bytes(download) + "/s",
            "total_sent":   c2.bytes_sent,
            "total_recv":   c2.bytes_recv,
        }

    # ── Per-Process Bandwidth (approximation) ─────────────────────────────

    def get_top_bandwidth_processes(self, n: int = 10) -> list[dict]:
        """Identify processes with the most open network connections (bandwidth proxy)."""
        conn_counts: dict[int, int] = defaultdict(int)
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.pid:
                    conn_counts[conn.pid] += 1
        except psutil.AccessDenied:
            pass

        result = []
        for pid, count in sorted(conn_counts.items(), key=lambda x: x[1], reverse=True)[:n]:
            try:
                p = psutil.Process(pid)
                result.append({
                    "pid":         pid,
                    "name":        p.name(),
                    "connections": count,
                    "cpu":         p.cpu_percent(interval=0),
                    "mem":         f"{p.memory_percent():.1f}%",
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                result.append({"pid": pid, "name": "N/A", "connections": count})
        return result

    # ── Connection History ────────────────────────────────────────────────

    def record_connections(self) -> None:
        """Snapshot current connections into the DB."""
        try:
            conns = psutil.net_connections(kind="inet")
            conn = get_db_connection()
            ts = now_str()
            with conn:
                for c in conns:
                    laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
                    raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
                    try:
                        proc_name = psutil.Process(c.pid).name() if c.pid else ""
                    except Exception:
                        proc_name = ""
                    import socket
                    proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
                    conn.execute(
                        "INSERT INTO network_connections "
                        "(timestamp, local_addr, remote_addr, protocol, status, pid, process_name) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (ts, laddr, raddr, proto, c.status, c.pid, proc_name)
                    )
            conn.close()
        except Exception as e:
            logger.warning(f"Failed to record connections: {e}")

    def get_connection_history(self, limit: int = 100) -> list[dict]:
        """Retrieve stored connection history from DB."""
        try:
            conn = get_db_connection()
            rows = conn.execute(
                "SELECT * FROM network_connections ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            conn.close()
            return [dict(r) for r in rows]
        except Exception as e:
            logger.error(f"Failed to fetch connection history: {e}")
            return []

    # ── Traffic Pattern Analysis ──────────────────────────────────────────

    def analyze_traffic_patterns(self, history: list[dict] | None = None) -> dict:
        """Detect anomalous traffic patterns from connection history."""
        if history is None:
            history = self.get_connection_history(500)

        findings: list[str] = []

        # High-frequency remote connections
        remote_freq: dict[str, int] = defaultdict(int)
        for h in history:
            remote = (h.get("remote_addr") or "").split(":")[0]
            if remote:
                remote_freq[remote] += 1

        for ip, count in remote_freq.items():
            if count > 50:
                msg = f"High-frequency connections to {ip}: {count} times"
                findings.append(msg)
                save_alert("WARNING", "TRAFFIC", msg)

        # Connections to suspicious ports
        NET_CFG = CONFIG.get("network", {})
        SUSP_PORTS = set(NET_CFG.get("suspicious_ports", []))
        for h in history:
            try:
                rport = int((h.get("remote_addr") or "").split(":")[-1])
                if rport in SUSP_PORTS:
                    findings.append(f"Connection to suspicious port {rport} from {h.get('process_name','?')}")
            except (ValueError, IndexError):
                pass

        # Large number of unique external IPs
        external_ips = set()
        for h in history:
            remote = (h.get("remote_addr") or "").split(":")[0]
            if remote and not remote.startswith(("10.", "192.168.", "172.", "127.", "")):
                external_ips.add(remote)
        if len(external_ips) > 30:
            findings.append(f"Connections to {len(external_ips)} unique external IPs — possible C&C or data exfil")
            save_alert("WARNING", "TRAFFIC", f"Many unique external IPs: {len(external_ips)}")

        return {
            "total_connections": len(history),
            "unique_remote_ips": len(remote_freq),
            "unique_external_ips": len(external_ips),
            "anomalies": findings,
        }

    # ── Real-time Monitor ─────────────────────────────────────────────────

    def start_monitoring(self, interval: int = 5, duration: int = 60) -> None:
        """Start a background thread to log bandwidth snapshots."""
        def _loop():
            end_time = time.time() + duration
            while self._monitoring and time.time() < end_time:
                snap = self.get_bandwidth_snapshot(interval)
                self.history.append(snap)
                # flag high bandwidth
                cfg_threshold = 50 * 1024 * 1024  # 50 MB/s
                if snap["upload_bps"] > cfg_threshold:
                    save_alert("WARNING", "TRAFFIC",
                               f"High upload: {snap['upload_str']}")
                time.sleep(interval)

        self._monitoring = True
        self._thread = threading.Thread(target=_loop, daemon=True, name="net_analyzer")
        self._thread.start()
        print(f"{Fore.GREEN}Network monitoring started (interval={interval}s, duration={duration}s){Style.RESET_ALL}")

    def stop_monitoring(self) -> None:
        self._monitoring = False
        if self._thread:
            self._thread.join(timeout=5)
        print(f"{Fore.YELLOW}Network monitoring stopped.{Style.RESET_ALL}")

    # ── Per-interface Stats ───────────────────────────────────────────────

    def get_interface_summary(self) -> list[dict]:
        counters = psutil.net_io_counters(pernic=True)
        result = []
        for iface, c in counters.items():
            result.append({
                "interface":    iface,
                "bytes_sent":   c.bytes_sent,
                "bytes_recv":   c.bytes_recv,
                "packets_sent": c.packets_sent,
                "packets_recv": c.packets_recv,
                "errors_in":    c.errin,
                "errors_out":   c.errout,
                "drops_in":     c.dropin,
                "drops_out":    c.dropout,
            })
        return result

    # ── Display Methods ───────────────────────────────────────────────────

    def display_bandwidth(self) -> None:
        print_header("REAL-TIME BANDWIDTH")
        print(f"  {Fore.CYAN}Measuring over 2 seconds...{Style.RESET_ALL}")
        snap = self.get_bandwidth_snapshot(2)
        print(f"\n  ⬆  Upload:   {Fore.YELLOW}{snap['upload_str']}{Style.RESET_ALL}")
        print(f"  ⬇  Download: {Fore.CYAN}{snap['download_str']}{Style.RESET_ALL}")
        print(f"\n  Total Sent:     {format_bytes(snap['total_sent'])}")
        print(f"  Total Received: {format_bytes(snap['total_recv'])}")

    def display_top_processes(self) -> None:
        print_header("BANDWIDTH-HEAVY PROCESSES")
        procs = self.get_top_bandwidth_processes()
        rows = [[p.get("pid"), p.get("name"), p.get("connections"),
                 f"{p.get('cpu',0):.1f}%", p.get("mem","?")] for p in procs]
        headers = ["PID", "Process", "Connections", "CPU%", "MEM%"]
        print(tabulate(rows, headers=headers, tablefmt="fancy_grid"))

    def display_interface_summary(self) -> None:
        print_header("NETWORK INTERFACE SUMMARY")
        ifaces = self.get_interface_summary()
        rows = [[
            i["interface"],
            format_bytes(i["bytes_sent"]),
            format_bytes(i["bytes_recv"]),
            i["packets_sent"],
            i["packets_recv"],
            i["errors_in"] + i["errors_out"],
            i["drops_in"] + i["drops_out"],
        ] for i in ifaces]
        headers = ["Interface", "Sent", "Recv", "Pkts↑", "Pkts↓", "Errors", "Drops"]
        print(tabulate(rows, headers=headers, tablefmt="fancy_grid"))

    def display_traffic_analysis(self) -> None:
        print_header("TRAFFIC PATTERN ANALYSIS")
        self.record_connections()
        analysis = self.analyze_traffic_patterns()
        print(f"  Total connection records: {analysis['total_connections']}")
        print(f"  Unique remote IPs:        {analysis['unique_remote_ips']}")
        print(f"  External IPs:             {analysis['unique_external_ips']}")
        if analysis["anomalies"]:
            print(f"\n  {Fore.RED}⚠ Anomalies Detected:{Style.RESET_ALL}")
            for a in analysis["anomalies"]:
                print(f"    → {a}")
        else:
            print(f"\n  {Fore.GREEN}✓ No traffic anomalies detected.{Style.RESET_ALL}")

    def run_full_scan(self) -> dict:
        print_header("FULL NETWORK TRAFFIC ANALYSIS")
        self.display_bandwidth()
        self.display_top_processes()
        self.display_interface_summary()
        self.display_traffic_analysis()
        save_scan("NETWORK_TRAFFIC", 0, "SAFE", "Network traffic analysis complete.")
        return {"scan_time": now_str()}

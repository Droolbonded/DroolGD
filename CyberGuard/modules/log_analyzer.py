"""
DroolGD – Log Analysis Module
Reads system logs, detects failed logins, suspicious commands, errors,
maintains scan history, and exports log summaries.
"""

import os
import re
import json
import gzip
import platform
import subprocess
import datetime
from collections import defaultdict
from tabulate import tabulate
from colorama import Fore, Style

from .utils import (
    CONFIG, logger, print_header, print_section,
    now_str, save_scan, save_alert, get_db_connection, IS_WINDOWS, IS_LINUX, BASE_DIR
)

LOG_DIR = os.path.join(BASE_DIR, CONFIG.get("logging", {}).get("log_dir", "logs"))

LINUX_LOG_FILES = [
    "/var/log/auth.log",
    "/var/log/secure",
    "/var/log/syslog",
    "/var/log/messages",
    "/var/log/kern.log",
    "/var/log/dpkg.log",
    "/var/log/apt/history.log",
    "/var/log/faillog",
]

FAILED_LOGIN_PATTERNS = [
    re.compile(r"Failed password for (\S+) from ([\d.]+)", re.I),
    re.compile(r"Invalid user (\S+) from ([\d.]+)", re.I),
    re.compile(r"authentication failure.*user=(\S+)", re.I),
    re.compile(r"FAILED LOGIN.*FOR (.+?) FROM ([\d.]+)", re.I),
]

SUSPICIOUS_CMD_PATTERNS = [
    (re.compile(r"sudo\s+su\s*-?\s*$", re.I),          "sudo su (full root shell)"),
    (re.compile(r"chmod\s+777",         re.I),          "chmod 777 (world-writable)"),
    (re.compile(r"wget.*http.*\|\s*sh", re.I),          "wget|sh (remote code exec)"),
    (re.compile(r"curl.*http.*\|\s*bash",re.I),         "curl|bash (remote code exec)"),
    (re.compile(r"nc\s+.*-[elpELP]",    re.I),          "netcat listener"),
    (re.compile(r"python.*-c.*exec",    re.I),          "python exec()"),
    (re.compile(r"base64.*--decode",    re.I),          "base64 decode pipe"),
    (re.compile(r"dd\s+if=.*of=/dev/", re.I),           "dd to device (disk wipe risk)"),
    (re.compile(r"rm\s+-rf\s+/",       re.I),           "rm -rf / (dangerous!)"),
    (re.compile(r"useradd|adduser",     re.I),          "New user created"),
    (re.compile(r"passwd\s+\S+",        re.I),          "Password changed"),
    (re.compile(r"crontab\s+-e",        re.I),          "Crontab modified"),
    (re.compile(r"visudo",              re.I),          "sudoers modified"),
    (re.compile(r"iptables.*-F",        re.I),          "Firewall rules flushed"),
    (re.compile(r"systemctl\s+stop\s+(firewall|ufw|iptables)", re.I), "Firewall stopped"),
]


class LogAnalyzer:
    """Analyzes system logs for security events."""

    def __init__(self):
        self.failed_logins: list[dict] = []
        self.suspicious_cmds: list[dict] = []

    # ── Log Reading ───────────────────────────────────────────────────────

    def read_log_file(self, path: str, max_lines: int = 5000) -> list[str]:
        """Read a plain-text or gzipped log file, returning last N lines."""
        lines = []
        try:
            opener = gzip.open if path.endswith(".gz") else open
            with opener(path, "rt", errors="replace") as f:
                lines = f.readlines()[-max_lines:]
        except (OSError, PermissionError) as e:
            logger.warning(f"Cannot read log {path}: {e}")
        return lines

    def read_linux_journal(self, unit: str = "", since: str = "1 day ago",
                           max_lines: int = 1000) -> list[str]:
        """Read systemd journal entries."""
        cmd = ["journalctl", "--no-pager", "-n", str(max_lines), "--since", since]
        if unit:
            cmd += ["-u", unit]
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
            return out.splitlines()
        except (FileNotFoundError, subprocess.SubprocessError):
            return []

    def read_windows_event_log(self, log_name: str = "Security",
                                max_events: int = 200) -> list[dict]:
        """Read Windows Event Log via PowerShell."""
        if not IS_WINDOWS:
            return []
        cmd = [
            "powershell", "-Command",
            f"Get-EventLog -LogName {log_name} -Newest {max_events} | "
            "Select-Object TimeGenerated, EntryType, Source, Message | ConvertTo-Json"
        ]
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=30)
            events = json.loads(out)
            if isinstance(events, dict):
                events = [events]
            return events
        except Exception:
            return []

    # ── Failed Login Detection ────────────────────────────────────────────

    def detect_failed_logins(self, lines: list[str] | None = None,
                              threshold: int = 5) -> list[dict]:
        """Parse log lines for failed SSH/login attempts."""
        if lines is None:
            all_lines = []
            for path in LINUX_LOG_FILES:
                if os.path.exists(path):
                    all_lines.extend(self.read_log_file(path))
            lines = all_lines

        ip_counts: dict[str, int]   = defaultdict(int)
        user_counts: dict[str, int] = defaultdict(int)
        events: list[dict]          = []

        for line in lines:
            for pattern in FAILED_LOGIN_PATTERNS:
                m = pattern.search(line)
                if m:
                    groups = m.groups()
                    user = groups[0] if groups else "unknown"
                    ip   = groups[1] if len(groups) > 1 else "unknown"
                    ip_counts[ip] += 1
                    user_counts[user] += 1
                    events.append({"user": user, "ip": ip, "line": line.strip()[:120]})
                    break

        # Flag IPs/users exceeding threshold
        brute_force = []
        for ip, count in ip_counts.items():
            if count >= threshold:
                msg = f"Brute-force suspected from {ip}: {count} failed attempts"
                brute_force.append({"ip": ip, "count": count, "type": "brute_force_ip"})
                save_alert("CRITICAL", "AUTH", msg)

        for user, count in user_counts.items():
            if count >= threshold:
                brute_force.append({"user": user, "count": count, "type": "brute_force_user"})

        self.failed_logins = brute_force
        return brute_force

    # ── Suspicious Command Detection ──────────────────────────────────────

    def detect_suspicious_commands(self, lines: list[str] | None = None) -> list[dict]:
        """Scan log lines for dangerous command patterns."""
        if lines is None:
            lines = self.read_linux_journal(since="1 day ago")

        detections = []
        for line in lines:
            for pattern, desc in SUSPICIOUS_CMD_PATTERNS:
                if pattern.search(line):
                    detections.append({
                        "description": desc,
                        "line":        line.strip()[:120],
                    })
                    save_alert("WARNING", "COMMANDS", f"Suspicious command: {desc}")
                    break
        self.suspicious_cmds = detections
        return detections

    # ── Error / Warning Analysis ──────────────────────────────────────────

    def analyze_errors(self, lines: list[str]) -> dict:
        """Count error and warning occurrences in log lines."""
        counts = {"ERROR": 0, "WARN": 0, "CRITICAL": 0, "FAIL": 0}
        for line in lines:
            upper = line.upper()
            for key in counts:
                if key in upper:
                    counts[key] += 1
        return counts

    # ── Scan History ──────────────────────────────────────────────────────

    def get_scan_history(self, limit: int = 20) -> list[dict]:
        """Retrieve recent scan history from the database."""
        try:
            conn = get_db_connection()
            rows = conn.execute(
                "SELECT * FROM scan_history ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            conn.close()
            return [dict(r) for r in rows]
        except Exception as e:
            logger.error(f"Failed to fetch scan history: {e}")
            return []

    def get_alert_history(self, limit: int = 50) -> list[dict]:
        """Retrieve recent alerts from the database."""
        try:
            conn = get_db_connection()
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            conn.close()
            return [dict(r) for r in rows]
        except Exception as e:
            logger.error(f"Failed to fetch alerts: {e}")
            return []

    # ── Log Export ────────────────────────────────────────────────────────

    def export_summary(self, output_path: str | None = None) -> str:
        """Export a JSON summary of recent scans and alerts."""
        history = self.get_scan_history(50)
        alerts  = self.get_alert_history(100)
        summary = {
            "generated": now_str(),
            "scan_count":  len(history),
            "alert_count": len(alerts),
            "scans":       history,
            "alerts":      alerts,
        }
        if not output_path:
            reports_dir = os.path.join(BASE_DIR, CONFIG.get("reporting", {}).get("output_dir", "reports"))
            os.makedirs(reports_dir, exist_ok=True)
            output_path = os.path.join(reports_dir, f"log_summary_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        with open(output_path, "w") as f:
            json.dump(summary, f, indent=2, default=str)
        return output_path

    def filter_log_lines(self, lines: list[str], keyword: str) -> list[str]:
        """Case-insensitive keyword filter on log lines."""
        kw = keyword.lower()
        return [l for l in lines if kw in l.lower()]

    # ── Display Methods ───────────────────────────────────────────────────

    def display_failed_logins(self) -> None:
        print_header("FAILED LOGIN ATTEMPTS")
        results = self.detect_failed_logins()
        if not results:
            print(f"{Fore.GREEN}✓ No significant brute-force activity detected.{Style.RESET_ALL}")
            return
        rows = [[r.get("ip",""), r.get("user",""), r.get("count",""), r.get("type","")] for r in results]
        print(tabulate(rows, headers=["IP", "User", "Count", "Type"], tablefmt="fancy_grid"))

    def display_suspicious_commands(self) -> None:
        print_header("SUSPICIOUS COMMAND DETECTION")
        cmds = self.detect_suspicious_commands()
        if not cmds:
            print(f"{Fore.GREEN}✓ No suspicious commands detected in recent logs.{Style.RESET_ALL}")
            return
        print(f"{Fore.RED}⚠ {len(cmds)} suspicious command(s) found:{Style.RESET_ALL}\n")
        for c in cmds[:30]:
            print(f"  {Fore.RED}[{c['description']}]{Style.RESET_ALL}")
            print(f"       {c['line'][:100]}")
            print()

    def display_scan_history(self) -> None:
        print_header("SCAN HISTORY")
        history = self.get_scan_history(20)
        if not history:
            print(f"{Fore.YELLOW}No scan history found.{Style.RESET_ALL}")
            return
        rows = []
        for h in history:
            level = h.get("threat_level","SAFE")
            icon  = "🔴" if level == "CRITICAL" else ("🟡" if level == "WARNING" else "🟢")
            rows.append([
                h.get("id"),
                h.get("timestamp","")[:19],
                h.get("scan_type",""),
                h.get("findings_count", 0),
                f"{icon} {level}",
            ])
        headers = ["ID", "Time", "Type", "Findings", "Level"]
        print(tabulate(rows, headers=headers, tablefmt="fancy_grid"))

    def display_alert_history(self) -> None:
        print_header("ALERT HISTORY")
        alerts = self.get_alert_history(25)
        if not alerts:
            print(f"{Fore.GREEN}No alerts recorded.{Style.RESET_ALL}")
            return
        rows = []
        for a in alerts:
            sev = a.get("severity","INFO")
            color = Fore.RED if sev == "CRITICAL" else (Fore.YELLOW if sev == "WARNING" else Fore.CYAN)
            rows.append([
                a.get("timestamp","")[:19],
                f"{color}{sev}{Style.RESET_ALL}",
                a.get("category",""),
                a.get("message","")[:60],
            ])
        headers = ["Time", "Severity", "Category", "Message"]
        print(tabulate(rows, headers=headers, tablefmt="fancy_grid"))

    def display_droolGD_logs(self, lines: int = 40) -> None:
        """Display the DroolGD internal log file."""
        print_header("DroolGD INTERNAL LOGS")
        log_path = os.path.join(LOG_DIR, CONFIG.get("logging",{}).get("log_file","scan_history.log"))
        if not os.path.exists(log_path):
            print(f"{Fore.YELLOW}Log file not yet created.{Style.RESET_ALL}")
            return
        log_lines = self.read_log_file(log_path)[-lines:]
        for line in log_lines:
            line = line.rstrip()
            if "[ERROR]" in line or "[CRITICAL]" in line:
                print(f"  {Fore.RED}{line}{Style.RESET_ALL}")
            elif "[WARNING]" in line:
                print(f"  {Fore.YELLOW}{line}{Style.RESET_ALL}")
            else:
                print(f"  {line}")

    def run_full_scan(self) -> dict:
        print_header("FULL LOG ANALYSIS")
        self.display_failed_logins()
        self.display_suspicious_commands()
        self.display_scan_history()
        self.display_alert_history()
        total = len(self.failed_logins) + len(self.suspicious_cmds)
        level = "CRITICAL" if self.failed_logins else ("WARNING" if self.suspicious_cmds else "SAFE")
        save_scan("LOG", total, level, f"Failed logins: {len(self.failed_logins)}, Suspicious cmds: {len(self.suspicious_cmds)}")
        return {"failed_logins": self.failed_logins, "suspicious_cmds": self.suspicious_cmds,
                "threat_level": level, "scan_time": now_str()}

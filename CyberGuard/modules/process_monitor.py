"""
DroolGD – Process Monitor Module
Monitors running processes: CPU/RAM usage, suspicious detection,
process tree, hidden/duplicate system processes, and control actions.
"""

import os
import signal
import platform
import datetime
from typing import Optional
import psutil
from tabulate import tabulate
from colorama import Fore, Style

from .utils import (
    CONFIG, logger, colored, print_header, print_section,
    format_bytes, now_str, save_scan, save_alert, IS_WINDOWS
)

MALWARE_NAMES = set(CONFIG.get("malware", {}).get("known_malware_names", []))
CPU_THRESHOLD  = CONFIG.get("monitoring", {}).get("cpu_threshold", 80)
MEM_THRESHOLD  = CONFIG.get("monitoring", {}).get("memory_threshold", 85)

SYSTEM_EXECUTABLES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe",
    "explorer.exe", "services.exe", "smss.exe", "wininit.exe",
    "systemd", "init", "kthreadd", "bash", "sh", "python3", "python",
}


class ProcessMonitor:
    """Full-featured process monitoring engine."""

    def __init__(self):
        self.suspicious_processes: list[dict] = []
        self.scan_time: Optional[str] = None

    # ── Core Data Gathering ────────────────────────────────────────────────

    def get_all_processes(self) -> list[dict]:
        """Return a list of dicts for every running process."""
        processes = []
        for proc in psutil.process_iter([
            "pid", "name", "username", "status", "cpu_percent",
            "memory_percent", "memory_info", "exe", "cmdline",
            "create_time", "ppid", "num_threads"
        ]):
            try:
                info = proc.info
                info["create_time_str"] = datetime.datetime.fromtimestamp(
                    info.get("create_time", 0)
                ).strftime("%Y-%m-%d %H:%M:%S")
                info["memory_rss"] = (info.get("memory_info") or psutil._common.pmem(0, 0)).rss
                info["cmdline_str"] = " ".join(info.get("cmdline") or [])[:120]
                processes.append(info)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return processes

    def get_top_processes(self, sort_by: str = "cpu", n: int = 20) -> list[dict]:
        """Return top N processes sorted by CPU or memory."""
        procs = self.get_all_processes()
        key = "cpu_percent" if sort_by == "cpu" else "memory_percent"
        return sorted(procs, key=lambda p: p.get(key, 0) or 0, reverse=True)[:n]

    # ── Suspicious Detection ───────────────────────────────────────────────

    def is_suspicious(self, proc: dict) -> tuple[bool, list[str]]:
        """Return (is_suspicious, reasons) for a process dict."""
        reasons = []
        name = (proc.get("name") or "").lower()
        exe  = (proc.get("exe") or "").lower()
        cmd  = (proc.get("cmdline_str") or "").lower()

        if any(mal in name for mal in MALWARE_NAMES):
            reasons.append(f"Known malware name: {name}")

        if (proc.get("cpu_percent") or 0) > CPU_THRESHOLD:
            reasons.append(f"High CPU: {proc['cpu_percent']:.1f}%")

        if (proc.get("memory_percent") or 0) > MEM_THRESHOLD:
            reasons.append(f"High MEM: {proc['memory_percent']:.1f}%")

        suspicious_paths = CONFIG.get("malware", {}).get("suspicious_paths", [])
        for sp in suspicious_paths:
            if sp.lower() in exe or sp.lower() in cmd:
                reasons.append(f"Running from suspicious path: {sp}")
                break

        if name in SYSTEM_EXECUTABLES and exe:
            expected_dirs = (
                ["c:\\windows\\system32", "c:\\windows\\syswow64"] if IS_WINDOWS
                else ["/usr/bin", "/bin", "/sbin", "/usr/sbin", "/usr/lib/systemd"]
            )
            if not any(exe.startswith(d) for d in expected_dirs):
                reasons.append(f"System process running from unexpected path: {exe}")

        if proc.get("username") in ("root", "SYSTEM") and any(
            s in name for s in ["python", "node", "ruby", "perl", "php"]
        ):
            reasons.append(f"Interpreter running as privileged user")

        return bool(reasons), reasons

    def detect_suspicious_processes(self) -> list[dict]:
        """Scan all processes and return the suspicious ones."""
        self.suspicious_processes = []
        for proc in self.get_all_processes():
            flag, reasons = self.is_suspicious(proc)
            if flag:
                proc["reasons"] = reasons
                self.suspicious_processes.append(proc)
                save_alert(
                    "WARNING", "PROCESS",
                    f"Suspicious process: {proc.get('name')} (PID {proc.get('pid')})",
                    "; ".join(reasons)
                )
        return self.suspicious_processes

    def detect_duplicate_system_processes(self) -> list[dict]:
        """Find multiple instances of processes that should be unique."""
        single_instance = {"lsass.exe", "winlogon.exe", "csrss.exe", "wininit.exe", "smss.exe"}
        counts: dict[str, list] = {}
        for proc in self.get_all_processes():
            name = (proc.get("name") or "").lower()
            if name in single_instance:
                counts.setdefault(name, []).append(proc)

        duplicates = []
        for name, procs in counts.items():
            if len(procs) > 1:
                for p in procs:
                    p["dup_reason"] = f"Multiple instances of {name}"
                    duplicates.append(p)
        return duplicates

    # ── Process Tree ──────────────────────────────────────────────────────

    def get_process_tree(self, root_pid: Optional[int] = None) -> dict:
        """Build a parent→children process tree."""
        procs = {p["pid"]: p for p in self.get_all_processes() if p.get("pid")}
        children: dict[int, list] = {}
        for pid, p in procs.items():
            ppid = p.get("ppid", 0) or 0
            children.setdefault(ppid, []).append(pid)

        def build(pid: int, depth: int = 0) -> dict:
            p = procs.get(pid, {})
            return {
                "pid": pid,
                "name": p.get("name", "?"),
                "depth": depth,
                "children": [build(c, depth + 1) for c in children.get(pid, [])]
            }

        if root_pid:
            return build(root_pid)

        roots = [pid for pid in procs if procs[pid].get("ppid", 0) not in procs]
        return {"children": [build(r) for r in roots[:5]]}

    def print_process_tree(self, node: dict, indent: str = "") -> None:
        """Pretty-print a process tree node."""
        pid  = node.get("pid", "?")
        name = node.get("name", "?")
        flag, _ = self.is_suspicious({"name": name, "pid": pid, "cpu_percent": 0, "memory_percent": 0, "exe": "", "cmdline_str": ""})
        color = Fore.RED if flag else Fore.WHITE
        print(f"{indent}{color}[{pid}] {name}{Style.RESET_ALL}")
        for child in node.get("children", []):
            self.print_process_tree(child, indent + "  └─ ")

    # ── Process Control ───────────────────────────────────────────────────

    def kill_process(self, pid: int, force: bool = False) -> bool:
        """Terminate or force-kill a process by PID."""
        try:
            p = psutil.Process(pid)
            if force:
                p.kill()
            else:
                p.terminate()
            logger.warning(f"{'Killed' if force else 'Terminated'} PID {pid} ({p.name()})")
            return True
        except psutil.NoSuchProcess:
            logger.error(f"PID {pid} not found.")
            return False
        except psutil.AccessDenied:
            logger.error(f"Access denied to PID {pid}.")
            return False

    def suspend_process(self, pid: int) -> bool:
        """Suspend a process."""
        try:
            psutil.Process(pid).suspend()
            logger.warning(f"Suspended PID {pid}")
            return True
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            logger.error(f"Cannot suspend PID {pid}: {e}")
            return False

    def resume_process(self, pid: int) -> bool:
        """Resume a suspended process."""
        try:
            psutil.Process(pid).resume()
            logger.info(f"Resumed PID {pid}")
            return True
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            logger.error(f"Cannot resume PID {pid}: {e}")
            return False

    # ── Search / Filter ───────────────────────────────────────────────────

    def search_processes(self, query: str) -> list[dict]:
        """Search processes by name, PID, exe path, or command."""
        query = query.lower()
        return [
            p for p in self.get_all_processes()
            if query in str(p.get("pid", "")).lower()
            or query in (p.get("name") or "").lower()
            or query in (p.get("exe") or "").lower()
            or query in (p.get("cmdline_str") or "").lower()
        ]

    # ── Display Methods ───────────────────────────────────────────────────

    def display_all(self, sort_by: str = "cpu", n: int = 25) -> None:
        """Print top processes sorted by CPU or memory."""
        print_header(f"TOP {n} PROCESSES (sorted by {sort_by.upper()})")
        procs = self.get_top_processes(sort_by, n)
        rows = []
        for p in procs:
            flag, _ = self.is_suspicious(p)
            name = p.get("name", "?")
            if flag:
                name = f"{Fore.RED}{name} ⚠{Style.RESET_ALL}"
            rows.append([
                p.get("pid"),
                name,
                p.get("username", "?")[:15],
                f"{p.get('cpu_percent', 0):.1f}%",
                f"{p.get('memory_percent', 0):.1f}%",
                format_bytes(p.get("memory_rss", 0)),
                p.get("status", "?"),
                p.get("create_time_str", "?"),
            ])
        headers = ["PID", "Name", "User", "CPU%", "MEM%", "RSS", "Status", "Started"]
        print(tabulate(rows, headers=headers, tablefmt="fancy_grid"))

    def display_suspicious(self) -> None:
        """Scan and display suspicious processes."""
        print_header("SUSPICIOUS PROCESS SCAN")
        suspects = self.detect_suspicious_processes()
        if not suspects:
            print(f"{Fore.GREEN}✓ No suspicious processes detected.{Style.RESET_ALL}")
            save_scan("PROCESS", 0, "SAFE", "No suspicious processes found.")
            return

        print(f"{Fore.RED}⚠ Found {len(suspects)} suspicious process(es):{Style.RESET_ALL}\n")
        for p in suspects:
            print(f"  {Fore.RED}[{p.get('pid')}] {p.get('name')}{Style.RESET_ALL}")
            for r in p.get("reasons", []):
                print(f"       → {r}")
            print(f"       Path: {p.get('exe', 'N/A')}")
            print(f"       CMD:  {p.get('cmdline_str', 'N/A')[:80]}")
            print()

        save_scan("PROCESS", len(suspects), "CRITICAL" if suspects else "SAFE",
                  f"Found {len(suspects)} suspicious processes.")

    def display_process_detail(self, pid: int) -> None:
        """Display detailed info for a single PID."""
        try:
            p = psutil.Process(pid)
            print_header(f"PROCESS DETAIL: PID {pid}")
            info = {
                "Name":        p.name(),
                "PID":         p.pid,
                "Status":      p.status(),
                "Username":    p.username() if hasattr(p, "username") else "N/A",
                "Executable":  p.exe() if p.exe() else "N/A",
                "CPU%":        f"{p.cpu_percent(interval=0.5):.1f}%",
                "Memory%":     f"{p.memory_percent():.1f}%",
                "RSS":         format_bytes(p.memory_info().rss),
                "Threads":     p.num_threads(),
                "Created":     datetime.datetime.fromtimestamp(p.create_time()).strftime("%Y-%m-%d %H:%M:%S"),
                "PPID":        p.ppid(),
                "Command":     " ".join(p.cmdline())[:100] if p.cmdline() else "N/A",
            }
            for k, v in info.items():
                print(f"  {Fore.CYAN}{k:<15}{Style.RESET_ALL} {v}")
        except psutil.NoSuchProcess:
            print(f"{Fore.RED}PID {pid} not found.{Style.RESET_ALL}")
        except psutil.AccessDenied:
            print(f"{Fore.YELLOW}Access denied for PID {pid}.{Style.RESET_ALL}")

    def run_full_scan(self) -> dict:
        """Run a full process analysis and return structured results."""
        print_header("FULL PROCESS ANALYSIS")
        self.display_all()
        print_section("Suspicious Process Detection")
        self.display_suspicious()
        duplicates = self.detect_duplicate_system_processes()
        if duplicates:
            print_section("Duplicate System Processes Detected")
            for d in duplicates:
                print(f"  {Fore.RED}⚠ {d.get('name')} PID={d.get('pid')} {d.get('dup_reason','')}{Style.RESET_ALL}")
        return {
            "suspicious": self.suspicious_processes,
            "duplicates": duplicates,
            "scan_time": now_str(),
        }

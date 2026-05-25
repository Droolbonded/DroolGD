"""
DroolGD – File System Monitor Module
Scans for suspicious files, monitors critical paths, detects hidden files,
checks permissions, and watches for recent file creation.
"""

import os
import stat
import time
import platform
import datetime
import threading
from pathlib import Path
from typing import Optional
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileSystemEvent
from tabulate import tabulate
from colorama import Fore, Style

from .utils import (
    CONFIG, logger, print_header, print_section, format_bytes,
    hash_file, now_str, save_scan, save_alert, IS_WINDOWS, IS_LINUX
)

FILE_CFG    = CONFIG.get("malware", {})
SUSP_EXTS   = set(FILE_CFG.get("suspicious_extensions", []))
SUSP_PATHS  = FILE_CFG.get("suspicious_paths", [])

CRITICAL_PATHS_LINUX = [
    "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/hosts",
    "/etc/ssh/sshd_config", "/etc/crontab", "/boot/grub/grub.cfg",
    "/var/log/auth.log", "/var/log/syslog",
]

CRITICAL_PATHS_WINDOWS = [
    r"C:\Windows\System32\drivers\etc\hosts",
    r"C:\Windows\System32\config\SAM",
    r"C:\Windows\System32\config\SYSTEM",
    r"C:\Windows\win.ini",
]

CRITICAL_PATHS = CRITICAL_PATHS_WINDOWS if IS_WINDOWS else CRITICAL_PATHS_LINUX

WATCH_DIRS_LINUX   = ["/tmp", "/var/tmp", "/dev/shm", os.path.expanduser("~/Downloads")]
WATCH_DIRS_WINDOWS = [
    os.environ.get("TEMP", "C:\\Temp"),
    os.path.join(os.environ.get("APPDATA", ""), "Local", "Temp"),
    os.path.join(os.environ.get("USERPROFILE", "C:\\Users\\User"), "Downloads"),
]
WATCH_DIRS = WATCH_DIRS_WINDOWS if IS_WINDOWS else WATCH_DIRS_LINUX


class FileChangeHandler(FileSystemEventHandler):
    """Watchdog handler that records file system events."""

    def __init__(self, events_list: list):
        super().__init__()
        self.events = events_list

    def on_any_event(self, event: FileSystemEvent):
        if not event.is_directory:
            self.events.append({
                "time":  now_str(),
                "type":  event.event_type,
                "path":  event.src_path,
                "suspicious": _is_suspicious_extension(event.src_path),
            })
            if _is_suspicious_extension(event.src_path):
                save_alert("WARNING", "FILE",
                           f"Suspicious file event: {event.event_type} on {event.src_path}")


def _is_suspicious_extension(path: str) -> bool:
    return Path(path).suffix.lower() in SUSP_EXTS


def _is_hidden(path: str) -> bool:
    """Return True if a file is hidden (dot-file on Linux, hidden attr on Windows)."""
    try:
        name = os.path.basename(path)
        if IS_WINDOWS:
            import ctypes
            attrs = ctypes.windll.kernel32.GetFileAttributesW(path)
            return bool(attrs & 2) if attrs != -1 else False
        return name.startswith(".")
    except Exception:
        return False


def _file_permissions_str(path: str) -> str:
    try:
        mode = os.stat(path).st_mode
        return stat.filemode(mode)
    except OSError:
        return "N/A"


def _is_world_writable(path: str) -> bool:
    try:
        mode = os.stat(path).st_mode
        return bool(mode & stat.S_IWOTH)
    except OSError:
        return False


class FileMonitor:
    """Scans the file system for threats and monitors real-time changes."""

    def __init__(self):
        self.file_events: list[dict] = []
        self._observer: Optional[Observer] = None
        self._watching = False

    # ── Critical File Checks ──────────────────────────────────────────────

    def check_critical_files(self) -> list[dict]:
        """Verify integrity and accessibility of critical system files."""
        results = []
        for path in CRITICAL_PATHS:
            entry = {"path": path, "exists": os.path.exists(path), "issues": []}
            if entry["exists"]:
                entry["permissions"] = _file_permissions_str(path)
                entry["size"] = os.path.getsize(path)
                entry["hash"] = hash_file(path)
                if _is_world_writable(path):
                    entry["issues"].append("World-writable (dangerous!)")
                    save_alert("CRITICAL", "FILE",
                               f"Critical file is world-writable: {path}")
            else:
                entry["issues"].append("File missing")
            results.append(entry)
        return results

    # ── Suspicious File Scanner ───────────────────────────────────────────

    def scan_directory(self, directory: str, max_files: int = 500) -> list[dict]:
        """Scan a directory for suspicious files."""
        suspicious = []
        count = 0
        try:
            for root, dirs, files in os.walk(directory):
                dirs[:] = [d for d in dirs if not d.startswith(".")]  # skip hidden dirs
                for fname in files:
                    if count >= max_files:
                        break
                    fpath = os.path.join(root, fname)
                    reasons = []
                    ext = Path(fname).suffix.lower()

                    if ext in SUSP_EXTS:
                        reasons.append(f"Suspicious extension: {ext}")

                    if _is_hidden(fpath):
                        reasons.append("Hidden file")

                    try:
                        stat_info = os.stat(fpath)
                        age_hours = (time.time() - stat_info.st_mtime) / 3600
                        if age_hours < 24:
                            reasons.append(f"Recently modified ({age_hours:.1f}h ago)")
                        if stat_info.st_size == 0 and ext in SUSP_EXTS:
                            reasons.append("Zero-byte suspicious file")
                    except OSError:
                        pass

                    if reasons:
                        suspicious.append({
                            "path":     fpath,
                            "name":     fname,
                            "reasons":  reasons,
                            "ext":      ext,
                        })
                        save_alert("WARNING", "FILE",
                                   f"Suspicious file: {fpath}",
                                   "; ".join(reasons))
                    count += 1
        except (PermissionError, OSError):
            pass
        return suspicious

    def scan_watch_dirs(self) -> list[dict]:
        """Scan all configured watch directories."""
        results = []
        for d in WATCH_DIRS:
            if os.path.exists(d):
                results.extend(self.scan_directory(d))
        return results

    # ── Recent Files ──────────────────────────────────────────────────────

    def get_recent_files(self, directory: str, hours: int = 24,
                         max_files: int = 200) -> list[dict]:
        """Find files created or modified in the last N hours."""
        cutoff = time.time() - hours * 3600
        recent = []
        try:
            for root, dirs, files in os.walk(directory):
                dirs[:] = [d for d in dirs if not d.startswith(".")]
                for fname in files:
                    fpath = os.path.join(root, fname)
                    try:
                        st = os.stat(fpath)
                        if st.st_mtime >= cutoff:
                            recent.append({
                                "path":     fpath,
                                "size":     st.st_size,
                                "modified": datetime.datetime.fromtimestamp(
                                    st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                                "ext":      Path(fname).suffix.lower(),
                                "suspicious": _is_suspicious_extension(fpath),
                            })
                            if len(recent) >= max_files:
                                return recent
                    except OSError:
                        pass
        except (PermissionError, OSError):
            pass
        return recent

    # ── Hidden Files ──────────────────────────────────────────────────────

    def find_hidden_files(self, directory: str, max_files: int = 100) -> list[str]:
        """Find hidden files in a directory tree."""
        hidden = []
        try:
            for root, dirs, files in os.walk(directory):
                for name in files + dirs:
                    fpath = os.path.join(root, name)
                    if _is_hidden(fpath):
                        hidden.append(fpath)
                        if len(hidden) >= max_files:
                            return hidden
        except (PermissionError, OSError):
            pass
        return hidden

    # ── Real-time Watcher ─────────────────────────────────────────────────

    def start_watching(self, paths: Optional[list[str]] = None) -> None:
        """Start watchdog observer on specified or default watch directories."""
        watch_paths = paths or [d for d in WATCH_DIRS if os.path.exists(d)]
        if not watch_paths:
            logger.warning("No valid paths to watch.")
            return
        self._observer = Observer()
        handler = FileChangeHandler(self.file_events)
        for path in watch_paths:
            self._observer.schedule(handler, path, recursive=True)
            logger.info(f"Watching: {path}")
        self._observer.start()
        self._watching = True
        print(f"{Fore.GREEN}File watcher started on: {', '.join(watch_paths)}{Style.RESET_ALL}")

    def stop_watching(self) -> None:
        if self._observer:
            self._observer.stop()
            self._observer.join()
            self._watching = False
            print(f"{Fore.YELLOW}File watcher stopped.{Style.RESET_ALL}")

    # ── File Integrity ────────────────────────────────────────────────────

    def build_integrity_baseline(self, paths: list[str]) -> dict[str, str]:
        """Compute hashes for a list of files as a baseline."""
        baseline = {}
        for path in paths:
            h = hash_file(path)
            if h:
                baseline[path] = h
        return baseline

    def verify_integrity(self, baseline: dict[str, str]) -> list[dict]:
        """Compare current hashes against a baseline."""
        changes = []
        for path, expected in baseline.items():
            current = hash_file(path)
            if current is None:
                changes.append({"path": path, "issue": "File missing or unreadable"})
            elif current != expected:
                changes.append({"path": path, "issue": "Hash mismatch (file modified)"})
                save_alert("CRITICAL", "FILE", f"File integrity violation: {path}")
        return changes

    # ── Display Methods ───────────────────────────────────────────────────

    def display_critical_files(self) -> None:
        print_header("CRITICAL SYSTEM FILES CHECK")
        files = self.check_critical_files()
        rows = []
        for f in files:
            status = f"{Fore.GREEN}OK{Style.RESET_ALL}"
            if not f["exists"]:
                status = f"{Fore.RED}MISSING{Style.RESET_ALL}"
            elif f.get("issues"):
                status = f"{Fore.RED}⚠ {', '.join(f['issues'])}{Style.RESET_ALL}"
            rows.append([
                f["path"][-50:],
                "✓" if f["exists"] else "✗",
                f.get("permissions", "N/A"),
                format_bytes(f.get("size", 0)) if f.get("size") else "—",
                status,
            ])
        headers = ["Path", "Exists", "Perms", "Size", "Status"]
        print(tabulate(rows, headers=headers, tablefmt="fancy_grid"))

    def display_suspicious_files(self) -> None:
        print_header("SUSPICIOUS FILE SCAN")
        suspects = self.scan_watch_dirs()
        if not suspects:
            print(f"{Fore.GREEN}✓ No suspicious files found in watch directories.{Style.RESET_ALL}")
            save_scan("FILE", 0, "SAFE", "No suspicious files found.")
            return
        print(f"{Fore.RED}⚠ Found {len(suspects)} suspicious file(s):{Style.RESET_ALL}\n")
        for f in suspects[:50]:
            print(f"  {Fore.RED}{f['path']}{Style.RESET_ALL}")
            for r in f["reasons"]:
                print(f"       → {r}")
        save_scan("FILE", len(suspects), "WARNING", f"Found {len(suspects)} suspicious files.")

    def display_recent_files(self, directory: str = "/tmp", hours: int = 24) -> None:
        print_header(f"RECENTLY MODIFIED FILES (last {hours}h) in {directory}")
        if not os.path.exists(directory):
            print(f"{Fore.YELLOW}Directory not found: {directory}{Style.RESET_ALL}")
            return
        files = self.get_recent_files(directory, hours)
        rows = []
        for f in files[:40]:
            ext_disp = f["ext"]
            if f["suspicious"]:
                ext_disp = f"{Fore.RED}{ext_disp} ⚠{Style.RESET_ALL}"
            rows.append([
                f["path"][-55:],
                ext_disp,
                format_bytes(f["size"]),
                f["modified"],
            ])
        headers = ["Path", "Ext", "Size", "Modified"]
        print(tabulate(rows, headers=headers, tablefmt="fancy_grid"))

    def run_full_scan(self) -> dict:
        print_header("FULL FILE SYSTEM ANALYSIS")
        self.display_critical_files()
        self.display_suspicious_files()
        suspects = self.scan_watch_dirs()
        return {"suspicious_files": suspects, "scan_time": now_str()}

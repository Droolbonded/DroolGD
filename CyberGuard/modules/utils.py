"""
DroolGD – Utility Module
Shared helpers: config loader, logger, DB init, formatting, privilege checks.
"""

import os
import sys
import json
import sqlite3
import logging
import hashlib
import platform
import datetime
import re
from logging.handlers import RotatingFileHandler
from colorama import Fore, Style, init

init(autoreset=True)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ─── Configuration ────────────────────────────────────────────────────────────

def load_config() -> dict:
    """Load configuration from config.json."""
    config_path = os.path.join(BASE_DIR, "config.json")
    try:
        with open(config_path, "r") as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"{Fore.RED}[ERROR] config.json not found at {config_path}{Style.RESET_ALL}")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"{Fore.RED}[ERROR] Invalid JSON in config.json: {e}{Style.RESET_ALL}")
        sys.exit(1)


CONFIG = load_config()


# ─── Logger ───────────────────────────────────────────────────────────────────

def get_logger(name: str = "droolGD") -> logging.Logger:
    """Return a configured rotating file + stream logger."""
    log_cfg = CONFIG.get("logging", {})
    log_dir = os.path.join(BASE_DIR, log_cfg.get("log_dir", "logs"))
    log_file = log_cfg.get("log_file", "scan_history.log")
    max_bytes = log_cfg.get("max_size_mb", 50) * 1024 * 1024
    backup_count = log_cfg.get("backup_count", 5)
    level_str = log_cfg.get("level", "INFO")
    level = getattr(logging, level_str.upper(), logging.INFO)

    os.makedirs(log_dir, exist_ok=True)
    log_path = os.path.join(log_dir, log_file)

    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(level)
    fmt = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    fh = RotatingFileHandler(log_path, maxBytes=max_bytes, backupCount=backup_count)
    fh.setFormatter(fmt)

    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    sh.setLevel(logging.WARNING)

    logger.addHandler(fh)
    logger.addHandler(sh)
    return logger


logger = get_logger()


# ─── Database ─────────────────────────────────────────────────────────────────

def get_db_connection() -> sqlite3.Connection:
    """Return a SQLite connection with WAL mode."""
    db_cfg = CONFIG.get("database", {})
    db_path = os.path.join(BASE_DIR, db_cfg.get("path", "database/cyberguard.db"))
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_database():
    """Create all required tables if they don't exist."""
    conn = get_db_connection()
    with conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                findings_count INTEGER DEFAULT 0,
                threat_level TEXT DEFAULT 'SAFE',
                summary TEXT,
                details TEXT
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                message TEXT NOT NULL,
                details TEXT,
                acknowledged INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS network_connections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                local_addr TEXT,
                remote_addr TEXT,
                protocol TEXT,
                status TEXT,
                pid INTEGER,
                process_name TEXT
            );

            CREATE TABLE IF NOT EXISTS process_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                pid INTEGER,
                name TEXT,
                cpu_percent REAL,
                memory_percent REAL,
                status TEXT,
                suspicious INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS file_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT,
                file_path TEXT,
                file_hash TEXT,
                suspicious INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS system_baselines (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                cpu_avg REAL,
                mem_avg REAL,
                net_bytes_sent REAL,
                net_bytes_recv REAL,
                process_count INTEGER
            );
        """)
    conn.close()
    logger.info("Database initialized.")


# ─── Privilege Check ──────────────────────────────────────────────────────────

def check_privileges() -> bool:
    """Return True if running as root/admin."""
    if platform.system() == "Windows":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    else:
        return os.geteuid() == 0


def require_privileges(soft: bool = True) -> None:
    """Warn or exit if not running with elevated privileges."""
    cfg = CONFIG.get("security", {})
    if cfg.get("require_root", False) and not check_privileges():
        msg = "Some features require root/administrator privileges."
        if soft:
            print(f"{Fore.YELLOW}[WARNING] {msg}{Style.RESET_ALL}")
        else:
            print(f"{Fore.RED}[ERROR] {msg} Re-run as root/admin.{Style.RESET_ALL}")
            sys.exit(1)


# ─── Input Sanitization ───────────────────────────────────────────────────────

def sanitize_input(value: str) -> str:
    """Remove shell-injection characters from user input."""
    return re.sub(r"[;&|`$<>]", "", str(value)).strip()


def sanitize_path(path: str) -> str:
    """Normalize and validate a file path."""
    return os.path.normpath(os.path.abspath(path))


# ─── Formatting Helpers ───────────────────────────────────────────────────────

SEVERITY_COLORS = {
    "CRITICAL": Fore.RED + Style.BRIGHT,
    "HIGH":     Fore.RED,
    "WARNING":  Fore.YELLOW,
    "INFO":     Fore.CYAN,
    "SAFE":     Fore.GREEN,
}

THREAT_ICONS = {
    "SAFE":     "🟢",
    "WARNING":  "🟡",
    "CRITICAL": "🔴",
}


def colored(text: str, level: str = "INFO") -> str:
    color = SEVERITY_COLORS.get(level.upper(), "")
    return f"{color}{text}{Style.RESET_ALL}"


def print_header(title: str) -> None:
    width = 70
    print(f"\n{Fore.CYAN}{'═' * width}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}  {title}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'═' * width}{Style.RESET_ALL}\n")


def print_section(title: str) -> None:
    print(f"\n{Fore.YELLOW}── {title} {'─' * (60 - len(title))}{Style.RESET_ALL}")


def format_bytes(num: float) -> str:
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if abs(num) < 1024.0:
            return f"{num:.1f} {unit}"
        num /= 1024.0
    return f"{num:.1f} PB"


def format_uptime(seconds: float) -> str:
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h}h {m}m {s}s"


def now_str() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def timestamp_iso() -> str:
    return datetime.datetime.now().isoformat()


# ─── Hash Helpers ─────────────────────────────────────────────────────────────

def hash_file(path: str, algorithm: str = "sha256") -> str | None:
    """Compute the hash of a file. Returns None on error."""
    try:
        h = hashlib.new(algorithm)
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return None


def hash_string(data: str, algorithm: str = "sha256") -> str:
    return hashlib.new(algorithm, data.encode()).hexdigest()


# ─── Platform Helpers ─────────────────────────────────────────────────────────

IS_WINDOWS = platform.system() == "Windows"
IS_LINUX   = platform.system() == "Linux"
IS_MACOS   = platform.system() == "Darwin"
OS_NAME    = platform.system()


def is_windows() -> bool:
    return IS_WINDOWS


def is_linux() -> bool:
    return IS_LINUX


# ─── DB Record Helpers ────────────────────────────────────────────────────────

def save_scan(scan_type: str, findings: int, threat_level: str, summary: str, details: str = ""):
    """Persist a scan result to the database."""
    try:
        conn = get_db_connection()
        with conn:
            conn.execute(
                "INSERT INTO scan_history (timestamp, scan_type, findings_count, threat_level, summary, details) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (now_str(), scan_type, findings, threat_level, summary, details)
            )
        conn.close()
    except Exception as e:
        logger.error(f"Failed to save scan result: {e}")


def save_alert(severity: str, category: str, message: str, details: str = ""):
    """Persist an alert to the database."""
    try:
        conn = get_db_connection()
        with conn:
            conn.execute(
                "INSERT INTO alerts (timestamp, severity, category, message, details) VALUES (?, ?, ?, ?, ?)",
                (now_str(), severity, category, message, details)
            )
        conn.close()
    except Exception as e:
        logger.error(f"Failed to save alert: {e}")


def get_recent_scans(limit: int = 20) -> list:
    """Retrieve recent scan history from DB."""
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

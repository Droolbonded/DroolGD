"""
DroolGD – Network Monitor Module
Active connections, port scanning, suspicious IP detection,
DNS activity, and connection-to-process mapping.
"""

import socket
import subprocess
import ipaddress
import platform
from typing import Optional
import psutil
from tabulate import tabulate
from colorama import Fore, Style

from .utils import (
    CONFIG, logger, print_header, print_section,
    now_str, save_scan, save_alert, IS_WINDOWS, IS_LINUX
)

NET_CFG          = CONFIG.get("network", {})
SUSPICIOUS_PORTS = set(NET_CFG.get("suspicious_ports", []))
DANGEROUS_PORTS  = set(NET_CFG.get("dangerous_ports", []))
SCAN_TIMEOUT     = NET_CFG.get("scan_timeout", 3)

PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]

KNOWN_MALICIOUS_IPS: set[str] = set()  # Populated via threat intelligence feed


def _is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in PRIVATE_RANGES)
    except ValueError:
        return False


def _pid_to_process(pid: Optional[int]) -> str:
    if not pid:
        return "?"
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return f"PID:{pid}"


class NetworkMonitor:
    """Monitors active network connections and detects anomalies."""

    def __init__(self):
        self.connections: list[dict] = []
        self.suspicious: list[dict] = []

    # ── Active Connections ────────────────────────────────────────────────

    def get_connections(self, kind: str = "inet") -> list[dict]:
        """Return all network connections enriched with process info."""
        results = []
        try:
            for conn in psutil.net_connections(kind=kind):
                laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else ""
                raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else ""
                rip   = conn.raddr.ip if conn.raddr else ""
                rport = conn.raddr.port if conn.raddr else 0
                lport = conn.laddr.port if conn.laddr else 0

                entry = {
                    "proto":        "TCP" if conn.type == socket.SOCK_STREAM else "UDP",
                    "local_addr":   laddr,
                    "remote_addr":  raddr,
                    "remote_ip":    rip,
                    "remote_port":  rport,
                    "local_port":   lport,
                    "status":       conn.status,
                    "pid":          conn.pid,
                    "process":      _pid_to_process(conn.pid),
                    "suspicious":   False,
                    "reasons":      [],
                }

                reasons = []
                if rport in SUSPICIOUS_PORTS:
                    reasons.append(f"Suspicious remote port: {rport}")
                if lport in SUSPICIOUS_PORTS:
                    reasons.append(f"Suspicious local port: {lport}")
                if rport in DANGEROUS_PORTS:
                    reasons.append(f"Dangerous port: {rport}")
                if rip and not _is_private_ip(rip):
                    pass  # external IPs are fine; just flag known bad ones
                if rip in KNOWN_MALICIOUS_IPS:
                    reasons.append(f"Known malicious IP: {rip}")

                if reasons:
                    entry["suspicious"] = True
                    entry["reasons"]    = reasons
                    save_alert("WARNING", "NETWORK",
                               f"Suspicious connection to {raddr} ({entry['process']})",
                               "; ".join(reasons))

                results.append(entry)
        except psutil.AccessDenied:
            logger.warning("Access denied listing network connections (run as root for full visibility).")

        self.connections = results
        return results

    # ── Port Scanning ─────────────────────────────────────────────────────

    def scan_ports(self, host: str = "127.0.0.1",
                   port_range: tuple[int, int] = (1, 1024)) -> list[dict]:
        """TCP connect scan on the given host and port range."""
        open_ports = []
        print(f"{Fore.CYAN}Scanning {host} ports {port_range[0]}-{port_range[1]}...{Style.RESET_ALL}")
        for port in range(port_range[0], port_range[1] + 1):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(SCAN_TIMEOUT / 100)
                try:
                    result = s.connect_ex((host, port))
                    if result == 0:
                        service = "unknown"
                        try:
                            service = socket.getservbyport(port)
                        except OSError:
                            pass
                        open_ports.append({
                            "port":       port,
                            "service":    service,
                            "dangerous":  port in DANGEROUS_PORTS,
                            "suspicious": port in SUSPICIOUS_PORTS,
                        })
                except (socket.error, OverflowError):
                    pass
        return open_ports

    def scan_common_ports(self, host: str = "127.0.0.1") -> list[dict]:
        """Quick scan of most common ports."""
        COMMON = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                  3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]
        results = []
        for port in COMMON:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.5)
                try:
                    if s.connect_ex((host, port)) == 0:
                        service = "unknown"
                        try:
                            service = socket.getservbyport(port)
                        except OSError:
                            pass
                        results.append({
                            "port":       port,
                            "service":    service,
                            "dangerous":  port in DANGEROUS_PORTS,
                            "suspicious": port in SUSPICIOUS_PORTS,
                        })
                except Exception:
                    pass
        return results

    # ── DNS Monitoring ────────────────────────────────────────────────────

    def get_dns_config(self) -> dict:
        """Read DNS server configuration from the OS."""
        dns_servers = []
        try:
            if IS_WINDOWS:
                out = subprocess.check_output(
                    ["ipconfig", "/all"], text=True, stderr=subprocess.DEVNULL
                )
                for line in out.splitlines():
                    if "DNS Servers" in line:
                        parts = line.split(":")
                        if len(parts) > 1:
                            dns_servers.append(parts[-1].strip())
            else:
                with open("/etc/resolv.conf") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("nameserver"):
                            dns_servers.append(line.split()[-1])
        except Exception as e:
            logger.warning(f"DNS config read error: {e}")

        suspicious_dns = ["8.8.4.4", "1.0.0.1"]  # just examples; real tool would have a curated list
        return {
            "servers": dns_servers,
            "suspicious": [d for d in dns_servers if d in suspicious_dns],
        }

    def resolve_hostname(self, hostname: str) -> str:
        """Resolve a hostname to IP."""
        try:
            return socket.gethostbyname(hostname)
        except socket.gaierror:
            return "unresolved"

    # ── Network Statistics ────────────────────────────────────────────────

    def get_interface_stats(self) -> dict:
        """Return per-interface IO counters and addresses."""
        stats = {}
        counters = psutil.net_io_counters(pernic=True)
        addrs    = psutil.net_if_addrs()
        for iface, cnt in counters.items():
            stats[iface] = {
                "bytes_sent":   cnt.bytes_sent,
                "bytes_recv":   cnt.bytes_recv,
                "packets_sent": cnt.packets_sent,
                "packets_recv": cnt.packets_recv,
                "errin":        cnt.errin,
                "errout":       cnt.errout,
                "dropin":       cnt.dropin,
                "dropout":      cnt.dropout,
                "addresses":    [str(a.address) for a in addrs.get(iface, [])],
            }
        return stats

    def get_total_io(self) -> dict:
        """Return total system-wide network IO counters."""
        c = psutil.net_io_counters()
        return {
            "bytes_sent":   c.bytes_sent,
            "bytes_recv":   c.bytes_recv,
            "packets_sent": c.packets_sent,
            "packets_recv": c.packets_recv,
        }

    # ── Display Methods ───────────────────────────────────────────────────

    def display_connections(self) -> None:
        """Print all active connections in a formatted table."""
        print_header("ACTIVE NETWORK CONNECTIONS")
        conns = self.get_connections()
        rows = []
        for c in conns:
            status = c.get("status", "")
            suspicious = c.get("suspicious", False)
            remote_disp = c.get("remote_addr", "—") or "—"
            if suspicious:
                remote_disp = f"{Fore.RED}{remote_disp} ⚠{Style.RESET_ALL}"
            rows.append([
                c.get("proto"),
                c.get("local_addr"),
                remote_disp,
                status,
                c.get("process"),
                c.get("pid", "?"),
            ])
        headers = ["Proto", "Local", "Remote", "Status", "Process", "PID"]
        print(tabulate(rows, headers=headers, tablefmt="fancy_grid"))
        suspicious_count = sum(1 for c in conns if c.get("suspicious"))
        if suspicious_count:
            print(f"\n{Fore.RED}⚠ {suspicious_count} suspicious connection(s) detected.{Style.RESET_ALL}")

    def display_port_scan(self) -> None:
        """Run and display a common-port scan on localhost."""
        print_header("LOCAL PORT SCAN")
        ports = self.scan_common_ports()
        if not ports:
            print(f"{Fore.GREEN}No open ports found on common port list.{Style.RESET_ALL}")
            return
        rows = []
        for p in ports:
            port_disp = str(p["port"])
            if p["dangerous"]:
                port_disp = f"{Fore.RED}{port_disp} ⚠ DANGEROUS{Style.RESET_ALL}"
            elif p["suspicious"]:
                port_disp = f"{Fore.YELLOW}{port_disp} ⚠ SUSPICIOUS{Style.RESET_ALL}"
            rows.append([port_disp, p["service"]])
        print(tabulate(rows, headers=["Port", "Service"], tablefmt="fancy_grid"))

    def display_interfaces(self) -> None:
        """Print interface stats."""
        print_header("NETWORK INTERFACE STATISTICS")
        stats = self.get_interface_stats()
        rows = []
        for iface, data in stats.items():
            from .utils import format_bytes
            rows.append([
                iface,
                format_bytes(data["bytes_sent"]),
                format_bytes(data["bytes_recv"]),
                data["packets_sent"],
                data["packets_recv"],
                data["errin"] + data["errout"],
                ", ".join(data["addresses"][:2]),
            ])
        headers = ["Interface", "Sent", "Recv", "Pkts Sent", "Pkts Recv", "Errors", "Addresses"]
        print(tabulate(rows, headers=headers, tablefmt="fancy_grid"))

    def display_dns(self) -> None:
        """Print DNS configuration."""
        print_section("DNS Configuration")
        dns = self.get_dns_config()
        print(f"  DNS Servers: {', '.join(dns['servers']) or 'N/A'}")
        if dns["suspicious"]:
            print(f"  {Fore.YELLOW}⚠ Potentially suspicious DNS: {', '.join(dns['suspicious'])}{Style.RESET_ALL}")

    def run_full_scan(self) -> dict:
        """Run a full network analysis."""
        print_header("FULL NETWORK ANALYSIS")
        self.display_connections()
        self.display_port_scan()
        self.display_interfaces()
        self.display_dns()
        suspicious_count = sum(1 for c in self.connections if c.get("suspicious"))
        level = "CRITICAL" if suspicious_count > 2 else ("WARNING" if suspicious_count else "SAFE")
        save_scan("NETWORK", suspicious_count, level,
                  f"Found {suspicious_count} suspicious connections.")
        return {
            "connections":       self.connections,
            "suspicious_count":  suspicious_count,
            "threat_level":      level,
            "scan_time":         now_str(),
        }

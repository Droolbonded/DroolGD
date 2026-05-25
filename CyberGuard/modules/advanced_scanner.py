"""
DroolGD – Advanced Port Scanner Module
Multi-threaded TCP port scanner with service detection and banner grabbing.
"""

import socket
import threading
import concurrent.futures
from colorama import Fore, Style
from .utils import print_header, print_section, logger

TOP_100_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 119, 135, 139, 143, 161, 194, 443,
    445, 512, 513, 514, 587, 631, 993, 995, 1080, 1194, 1433, 1521, 1723,
    2049, 2082, 2083, 2086, 2087, 2095, 2096, 3306, 3389, 4333, 4444, 5432,
    5900, 5985, 6379, 6443, 6881, 8008, 8080, 8081, 8443, 8888, 9000, 9090,
    9200, 9300, 9418, 10000, 11211, 27017, 27018, 27019, 50000,
    # Extra common
    20, 69, 123, 137, 138, 177, 427, 500, 520, 548, 554, 601, 623, 626,
    853, 873, 902, 989, 990, 992, 1080, 1194, 1433, 1900, 2000, 2375, 2376,
    2379, 3000, 3001, 3128, 4000, 4040, 5000, 5001, 5601, 7001, 7002, 7070,
    8000, 8001, 8009, 8083, 8500, 9001, 9100, 9999,
]

SERVICE_MAP: dict[int, str] = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP",
    110: "POP3", 111: "RPCbind", 119: "NNTP", 123: "NTP", 135: "MSRPC",
    137: "NetBIOS-ns", 138: "NetBIOS-dgm", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 194: "IRC", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 512: "rexec", 513: "rlogin", 514: "syslog",
    587: "SMTP-submission", 631: "IPP", 636: "LDAPS", 873: "rsync",
    902: "VMware", 989: "FTPS-data", 990: "FTPS", 993: "IMAPS",
    995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL",
    1521: "Oracle", 1723: "PPTP", 2049: "NFS", 2375: "Docker",
    2376: "Docker-TLS", 3000: "dev-server", 3306: "MySQL",
    3389: "RDP", 4444: "Metasploit", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM", 6379: "Redis", 6443: "Kubernetes",
    7001: "WebLogic", 8080: "HTTP-alt", 8443: "HTTPS-alt",
    8888: "Jupyter", 9000: "PHP-FPM", 9090: "Prometheus",
    9200: "Elasticsearch", 9300: "Elasticsearch-cluster",
    9418: "Git", 11211: "Memcached", 27017: "MongoDB",
    50000: "SAP",
}

DANGEROUS_PORTS = {21, 23, 135, 139, 445, 512, 513, 514, 4444, 5900, 6379,
                   11211, 27017, 2375, 3389, 9200}
SUSPICIOUS_PORTS = {22, 25, 53, 80, 110, 143, 161, 1080, 1433, 1521,
                    2049, 5432, 7001, 8080}


class AdvancedScanner:
    """Advanced multi-threaded TCP port scanner with banner grabbing."""

    def __init__(self, timeout: float = 0.8, max_workers: int = 150):
        self.timeout = timeout
        self.max_workers = max_workers

    # ── Core scanning ──────────────────────────────────────────────────────

    def scan_port(self, host: str, port: int) -> dict | None:
        """Try to connect to a single port. Returns dict if open, None if closed."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                return {
                    "port":      port,
                    "state":     "open",
                    "service":   SERVICE_MAP.get(port, "unknown"),
                    "dangerous": port in DANGEROUS_PORTS,
                    "suspicious": port in SUSPICIOUS_PORTS,
                }
        except Exception:
            pass
        return None

    def scan_ports(self, host: str, port_list: list[int]) -> list[dict]:
        """Scan a list of ports concurrently."""
        open_ports: list[dict] = []
        lock = threading.Lock()

        def _check(p):
            r = self.scan_port(host, p)
            if r:
                with lock:
                    open_ports.append(r)

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            ex.map(_check, port_list)

        open_ports.sort(key=lambda x: x["port"])
        return open_ports

    def grab_banner(self, host: str, port: int) -> str:
        """Attempt to grab a service banner."""
        probes = {
            80:  b"HEAD / HTTP/1.0\r\n\r\n",
            8080: b"HEAD / HTTP/1.0\r\n\r\n",
            8443: b"HEAD / HTTP/1.0\r\n\r\n",
            21:  b"",
            22:  b"",
            25:  b"",
            110: b"",
            143: b"",
        }
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            sock.connect((host, port))
            probe = probes.get(port)
            if probe is not None and probe:
                sock.send(probe)
            banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
            sock.close()
            return banner[:120] if banner else ""
        except Exception:
            return ""

    def os_hint(self, open_ports: list[dict]) -> str:
        """Guess OS from open ports heuristic."""
        ports = {p["port"] for p in open_ports}
        if 445 in ports and 135 in ports:
            return "Windows (SMB/RPC)"
        if 22 in ports and 111 in ports:
            return "Linux/Unix"
        if 22 in ports:
            return "Linux/Unix (SSH)"
        if 3389 in ports:
            return "Windows (RDP)"
        return "Unknown"

    # ── Display helpers ────────────────────────────────────────────────────

    def display_scan(self, host: str, port_list: list[int], grab_banners: bool = False):
        """Run scan and display formatted results."""
        from .i18n import t
        print_header(t("portscan_title"))
        print(f"  {Fore.CYAN}{t('portscan_scanning')}: {host}  ({len(port_list)} ports){Style.RESET_ALL}\n")

        results = self.scan_ports(host, port_list)

        if not results:
            print(f"  {Fore.GREEN}✓ {t('portscan_no_open')}{Style.RESET_ALL}")
            return results

        print(f"  {Fore.YELLOW}⚠ {len(results)} {t('portscan_open')}{Style.RESET_ALL}\n")

        # Header
        print(f"  {Fore.WHITE}{'PORT':<8} {'SERVICE':<20} {'FLAG':<18} {'BANNER'}{Style.RESET_ALL}")
        print(f"  {'─'*70}")

        for p in results:
            flag_color = Fore.RED if p["dangerous"] else (Fore.YELLOW if p["suspicious"] else Fore.GREEN)
            flag_text  = t("portscan_dangerous") if p["dangerous"] else (t("portscan_suspicious") if p["suspicious"] else t("open"))

            banner = ""
            if grab_banners:
                banner = self.grab_banner(host, p["port"])

            print(f"  {Fore.CYAN}{p['port']:<8}{Style.RESET_ALL}"
                  f"{p['service']:<20}"
                  f"{flag_color}{flag_text:<18}{Style.RESET_ALL}"
                  f"{Fore.WHITE}{banner}{Style.RESET_ALL}")

        os_guess = self.os_hint(results)
        print(f"\n  {Fore.CYAN}OS Hint: {os_guess}{Style.RESET_ALL}")
        return results

    def run_interactive(self):
        """Interactive port scanner CLI."""
        from .i18n import t
        print_header(t("portscan_title"))

        # Target
        raw_host = input(f"  {t('portscan_target')}").strip() or "127.0.0.1"
        try:
            host = socket.gethostbyname(raw_host)
        except socket.gaierror:
            print(f"  {Fore.RED}Cannot resolve host: {raw_host}{Style.RESET_ALL}")
            return

        # Mode
        print(f"\n  {t('portscan_mode')}")
        print(f"  [1] {t('portscan_mode_1')}")
        print(f"  [2] {t('portscan_mode_2')}")
        print(f"  [3] {t('portscan_mode_3')}")
        print(f"  [4] {t('portscan_mode_4')}")
        mode = input(f"  {t('choice')} [1]: ").strip() or "1"

        if mode == "1":
            ports = list(set(TOP_100_PORTS))
        elif mode == "2":
            raw = input(f"  {t('portscan_range')}").strip() or "1-1024"
            try:
                start, end = map(int, raw.replace("-", ":").split(":"))
                ports = list(range(start, end + 1))
            except ValueError:
                print(f"  {Fore.RED}Invalid range format.{Style.RESET_ALL}")
                return
        elif mode == "3":
            ports = list(range(1, 65536))
        elif mode == "4":
            ports = list(set(TOP_100_PORTS))
            self.display_scan(host, ports, grab_banners=True)
            return
        else:
            ports = list(set(TOP_100_PORTS))

        self.display_scan(host, ports, grab_banners=False)

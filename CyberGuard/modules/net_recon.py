"""
DroolGD – Network Reconnaissance Module
ARP scan, DNS lookup, WHOIS, subdomain enumeration, traceroute.
"""

import socket
import subprocess
import platform
import ipaddress
from colorama import Fore, Style
from .utils import print_header, print_section, IS_WINDOWS, logger

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "smtp", "pop", "imap", "webmail", "ns1", "ns2",
    "dns", "mx", "vpn", "remote", "blog", "dev", "staging", "test", "api",
    "admin", "portal", "cdn", "static", "media", "img", "assets", "secure",
    "login", "app", "m", "mobile", "support", "help", "docs", "wiki",
    "git", "gitlab", "github", "ci", "jenkins", "jira", "confluence",
    "grafana", "monitor", "status", "health", "dashboard", "analytics",
    "shop", "store", "checkout", "payment", "auth", "sso", "oauth",
    "beta", "demo", "preview", "old", "new", "v1", "v2", "v3",
]

DNS_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "PTR"]


class NetRecon:
    """Network reconnaissance toolkit."""

    # ── ARP Scan ───────────────────────────────────────────────────────────────

    def arp_scan(self, network: str | None = None) -> list[dict]:
        """Discover live hosts on local network using ARP (needs root/sudo on Linux)."""
        hosts = []
        if network is None:
            network = self._detect_local_network()

        try:
            net = ipaddress.ip_network(network, strict=False)
        except ValueError:
            return hosts

        # Try scapy if available, else fallback to ping sweep
        try:
            from scapy.layers.l2 import ARP, Ether
            from scapy.sendrecv import srp
            import scapy.config
            scapy.config.conf.verb = 0

            pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network))
            answered, _ = srp(pkt, timeout=2, verbose=False)
            for _, rcv in answered:
                hosts.append({"ip": rcv.psrc, "mac": rcv.hwsrc, "method": "ARP"})
        except Exception:
            hosts = self._ping_sweep(str(network))
        return hosts

    def _ping_sweep(self, network: str) -> list[dict]:
        """Fallback: ICMP ping sweep."""
        hosts = []
        try:
            net = ipaddress.ip_network(network, strict=False)
            for host in list(net.hosts())[:254]:
                ip = str(host)
                if self._is_alive(ip):
                    hosts.append({"ip": ip, "mac": "n/a", "method": "ping"})
        except Exception:
            pass
        return hosts

    def _is_alive(self, ip: str) -> bool:
        flag = "-n" if IS_WINDOWS else "-c"
        try:
            out = subprocess.run(
                ["ping", flag, "1", "-W", "1", ip],
                capture_output=True, timeout=2
            )
            return out.returncode == 0
        except Exception:
            return False

    def _detect_local_network(self) -> str:
        """Detect local subnet."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            parts = local_ip.split(".")
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        except Exception:
            return "192.168.1.0/24"

    # ── DNS Lookup ─────────────────────────────────────────────────────────────

    def dns_lookup(self, domain: str) -> dict:
        """Perform DNS lookups for common record types."""
        results = {"domain": domain, "records": {}}
        # A record (basic)
        try:
            addrs = socket.getaddrinfo(domain, None)
            ipv4 = list({a[4][0] for a in addrs if a[0] == socket.AF_INET})
            ipv6 = list({a[4][0] for a in addrs if a[0] == socket.AF_INET6})
            if ipv4: results["records"]["A"]    = ipv4
            if ipv6: results["records"]["AAAA"] = ipv6
        except Exception:
            pass
        # MX, NS, TXT via dig/nslookup if available
        for rtype in ["MX", "NS", "TXT", "CNAME"]:
            records = self._dig(domain, rtype)
            if records:
                results["records"][rtype] = records
        # PTR
        try:
            ptr = socket.gethostbyaddr(domain)
            results["records"]["PTR"] = [ptr[0]]
        except Exception:
            pass
        return results

    def _dig(self, domain: str, rtype: str) -> list[str]:
        """Use dig or nslookup to query record type."""
        try:
            if not IS_WINDOWS:
                out = subprocess.run(
                    ["dig", "+short", rtype, domain],
                    capture_output=True, text=True, timeout=5
                )
                lines = [l.strip() for l in out.stdout.splitlines() if l.strip()]
                return lines
            else:
                out = subprocess.run(
                    ["nslookup", f"-type={rtype}", domain],
                    capture_output=True, text=True, timeout=5
                )
                return [l.strip() for l in out.stdout.splitlines() if l.strip() and "=" in l]
        except Exception:
            return []

    # ── WHOIS ──────────────────────────────────────────────────────────────────

    def whois(self, target: str) -> str:
        """WHOIS query using system whois command."""
        if IS_WINDOWS:
            return "WHOIS not available on Windows (install whois from sysinternals)."
        try:
            out = subprocess.run(
                ["whois", target], capture_output=True, text=True, timeout=15
            )
            return out.stdout[:3000] if out.stdout else out.stderr[:500]
        except FileNotFoundError:
            return "whois command not found. Install with: sudo apt install whois"
        except Exception as e:
            return str(e)

    # ── Subdomain Enum ─────────────────────────────────────────────────────────

    def enumerate_subdomains(self, domain: str, wordlist: list[str] | None = None) -> list[dict]:
        """Brute-force subdomains via DNS resolution."""
        found = []
        names = wordlist or COMMON_SUBDOMAINS
        for sub in names:
            fqdn = f"{sub}.{domain}"
            try:
                ip = socket.gethostbyname(fqdn)
                found.append({"subdomain": fqdn, "ip": ip})
            except socket.gaierror:
                pass
        return found

    # ── Traceroute ─────────────────────────────────────────────────────────────

    def traceroute(self, target: str, max_hops: int = 20) -> list[dict]:
        """Run traceroute/tracert."""
        hops = []
        cmd = ["tracert", "-h", str(max_hops), target] if IS_WINDOWS \
              else ["traceroute", "-m", str(max_hops), "-n", target]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            lines = out.stdout.splitlines()
            for line in lines:
                line = line.strip()
                if not line or line.startswith("traceroute") or line.startswith("Tracing"):
                    continue
                # Parse hop number + IP
                parts = line.split()
                if parts and parts[0].rstrip(".").isdigit():
                    hop_num = int(parts[0].rstrip("."))
                    ip = next((p for p in parts[1:] if self._is_ip(p)), "*")
                    hops.append({"hop": hop_num, "ip": ip, "raw": line[:80]})
        except FileNotFoundError:
            hops.append({"hop": 1, "ip": "traceroute not installed", "raw": ""})
        except Exception as e:
            hops.append({"hop": 1, "ip": str(e), "raw": ""})
        return hops

    def _is_ip(self, s: str) -> bool:
        try:
            socket.inet_aton(s)
            return True
        except Exception:
            return False

    # ── Display ────────────────────────────────────────────────────────────────

    def display_arp(self, network: str | None = None):
        from .i18n import t
        detected = self._detect_local_network()
        net = network or detected
        print_section(f"ARP Scan — {net}")
        print(f"  {Fore.CYAN}Scanning... (may need sudo){Style.RESET_ALL}")
        hosts = self.arp_scan(net)
        if hosts:
            print(f"  {Fore.YELLOW}{len(hosts)} {t('recon_hosts')}{Style.RESET_ALL}\n")
            print(f"  {'IP':<18} {'MAC':<20} Method")
            print(f"  {'─'*50}")
            for h in hosts:
                print(f"  {Fore.GREEN}{h['ip']:<18}{Style.RESET_ALL}{h['mac']:<20} {h['method']}")
        else:
            print(f"  {Fore.YELLOW}No hosts found (try with sudo).{Style.RESET_ALL}")

    def display_dns(self, domain: str):
        print_section(f"DNS Lookup — {domain}")
        result = self.dns_lookup(domain)
        if not result["records"]:
            print(f"  {Fore.YELLOW}No DNS records found.{Style.RESET_ALL}")
            return
        for rtype, vals in result["records"].items():
            print(f"  {Fore.CYAN}{rtype:<8}{Style.RESET_ALL}", end="")
            print(f"  {', '.join(vals[:5])}")

    def display_whois(self, target: str):
        print_section(f"WHOIS — {target}")
        out = self.whois(target)
        # Print only the interesting lines
        for line in out.splitlines()[:50]:
            if any(k in line.lower() for k in ["registrar", "creation", "expir",
                                                 "updated", "name server", "status",
                                                 "registrant", "country", "tech"]):
                print(f"  {Fore.CYAN}{line.strip()}{Style.RESET_ALL}")

    def display_subdomains(self, domain: str):
        from .i18n import t
        print_section(f"Subdomain Enumeration — {domain}")
        print(f"  {Fore.CYAN}Checking {len(COMMON_SUBDOMAINS)} subdomains...{Style.RESET_ALL}")
        found = self.enumerate_subdomains(domain)
        if found:
            print(f"  {Fore.YELLOW}{len(found)} subdomains found:{Style.RESET_ALL}")
            for s in found:
                print(f"  {Fore.GREEN}  {s['subdomain']:<40}{Style.RESET_ALL} {s['ip']}")
        else:
            print(f"  {Fore.GREEN}✓ No resolvable subdomains found.{Style.RESET_ALL}")

    def display_traceroute(self, target: str):
        from .i18n import t
        print_section(f"Traceroute — {target}")
        hops = self.traceroute(target)
        for h in hops:
            print(f"  {Fore.CYAN}{h['hop']:>3}{Style.RESET_ALL}  {h['raw'] or h['ip']}")

    def run_interactive(self):
        from .i18n import t
        print_header(t("recon_title"))
        print(f"\n  {t('recon_mode')}")
        print(f"  [1] {t('recon_mode_1')}")
        print(f"  [2] {t('recon_mode_2')}")
        print(f"  [3] {t('recon_mode_3')}")
        print(f"  [4] {t('recon_mode_4')}")
        print(f"  [5] {t('recon_mode_5')}")
        mode = input(f"  {t('choice')} [2]: ").strip() or "2"

        if mode == "1":
            net = input(f"  {t('recon_network')}").strip() or None
            self.display_arp(net)
        elif mode == "2":
            target = input(f"  {t('recon_target')}").strip()
            if target: self.display_dns(target)
        elif mode == "3":
            target = input(f"  {t('recon_target')}").strip()
            if target: self.display_whois(target)
        elif mode == "4":
            target = input(f"  {t('recon_target')}").strip()
            if target: self.display_subdomains(target)
        elif mode == "5":
            target = input(f"  {t('recon_target')}").strip()
            if target: self.display_traceroute(target)

"""
DroolGD – CVE / Exploit Search Module
Local CVE database + system package vulnerability check + online NVD lookup.
"""

import re
import subprocess
from colorama import Fore, Style
from .utils import print_header, print_section, IS_WINDOWS, logger

# ── Embedded mini CVE database (notable / high-impact) ───────────────────────
CVE_DB: list[dict] = [
    # Web / App
    {"id": "CVE-2021-44228", "score": 10.0, "severity": "CRITICAL", "software": "log4j",
     "desc": "Log4Shell — Remote Code Execution via JNDI injection in Apache Log4j 2.x"},
    {"id": "CVE-2021-45046", "score": 9.0,  "severity": "CRITICAL", "software": "log4j",
     "desc": "Log4j2 JNDI lookup bypass — DoS / RCE in certain configurations"},
    {"id": "CVE-2022-22965", "score": 9.8,  "severity": "CRITICAL", "software": "spring",
     "desc": "Spring4Shell — RCE via data binding in Spring MVC / WebFlux"},
    {"id": "CVE-2022-0847",  "score": 7.8,  "severity": "HIGH",     "software": "linux kernel",
     "desc": "Dirty Pipe — Linux kernel privilege escalation via pipe splicing"},
    {"id": "CVE-2021-3156",  "score": 7.8,  "severity": "HIGH",     "software": "sudo",
     "desc": "Baron Samedit — Heap buffer overflow in sudo, local privilege escalation"},
    {"id": "CVE-2021-4034",  "score": 7.8,  "severity": "HIGH",     "software": "polkit pkexec",
     "desc": "PwnKit — Local privilege escalation in pkexec"},
    {"id": "CVE-2020-1472",  "score": 10.0, "severity": "CRITICAL", "software": "netlogon windows",
     "desc": "ZeroLogon — Unauthenticated domain takeover via Netlogon protocol"},
    {"id": "CVE-2017-5638",  "score": 10.0, "severity": "CRITICAL", "software": "apache struts",
     "desc": "Apache Struts2 OGNL injection — RCE via Content-Type header"},
    {"id": "CVE-2017-0144",  "score": 8.1,  "severity": "HIGH",     "software": "windows smb",
     "desc": "EternalBlue — SMBv1 RCE used by WannaCry and NotPetya ransomware"},
    {"id": "CVE-2019-0708",  "score": 9.8,  "severity": "CRITICAL", "software": "windows rdp",
     "desc": "BlueKeep — Pre-auth RCE in Windows RDP service"},
    {"id": "CVE-2021-26084", "score": 9.8,  "severity": "CRITICAL", "software": "confluence",
     "desc": "Atlassian Confluence OGNL injection — unauthenticated RCE"},
    {"id": "CVE-2022-26134", "score": 9.8,  "severity": "CRITICAL", "software": "confluence",
     "desc": "Atlassian Confluence Server RCE via OGNL injection (0-day actively exploited)"},
    {"id": "CVE-2023-44487", "score": 7.5,  "severity": "HIGH",     "software": "http/2 nginx apache",
     "desc": "HTTP/2 Rapid Reset Attack — DDoS via stream cancellation"},
    {"id": "CVE-2023-23397", "score": 9.8,  "severity": "CRITICAL", "software": "microsoft outlook",
     "desc": "Outlook zero-click NTLM relay — attacker-controlled UNC path in email"},
    {"id": "CVE-2023-34048", "score": 9.8,  "severity": "CRITICAL", "software": "vmware vcenter",
     "desc": "vCenter Server heap overflow — unauthenticated RCE via DCERPC"},
    # Databases
    {"id": "CVE-2012-2122",  "score": 5.1,  "severity": "MEDIUM",   "software": "mysql",
     "desc": "MySQL authentication bypass — timing side-channel in password comparison"},
    {"id": "CVE-2022-21449", "score": 7.5,  "severity": "HIGH",     "software": "java jdk jre",
     "desc": "Psychic Signatures — ECDSA signature bypass in Java (CVE Bleichenbacher variant)"},
    # Network
    {"id": "CVE-2014-0160",  "score": 7.5,  "severity": "HIGH",     "software": "openssl",
     "desc": "Heartbleed — OpenSSL memory disclosure via TLS heartbeat extension"},
    {"id": "CVE-2014-6271",  "score": 9.8,  "severity": "CRITICAL", "software": "bash",
     "desc": "Shellshock — RCE via environment variable injection in Bash"},
    {"id": "CVE-2018-11776", "score": 8.1,  "severity": "HIGH",     "software": "apache struts",
     "desc": "Apache Struts namespace RCE — OGNL injection via namespace/action URL"},
    {"id": "CVE-2019-11510", "score": 10.0, "severity": "CRITICAL", "software": "pulse vpn",
     "desc": "Pulse Secure VPN arbitrary file read — pre-auth credential exposure"},
    {"id": "CVE-2020-0601",  "score": 8.1,  "severity": "HIGH",     "software": "windows",
     "desc": "CurveBall — Windows CryptoAPI spoofing via ECC certificate validation"},
    {"id": "CVE-2021-22986", "score": 9.8,  "severity": "CRITICAL", "software": "f5 bigip",
     "desc": "F5 BIG-IP iControl REST unauthenticated RCE"},
    {"id": "CVE-2022-30190", "score": 7.8,  "severity": "HIGH",     "software": "windows msdt",
     "desc": "Follina — MSDT RCE via malicious Office documents (0-day)"},
    {"id": "CVE-2023-20198", "score": 10.0, "severity": "CRITICAL", "software": "cisco ios xe",
     "desc": "Cisco IOS XE web UI privilege escalation — full device compromise"},
    # Python / pip
    {"id": "CVE-2021-29921", "score": 9.1,  "severity": "CRITICAL", "software": "python ipaddress",
     "desc": "Python ipaddress module — leading zeros in IP octets bypass validation"},
    {"id": "CVE-2022-42919", "score": 8.4,  "severity": "HIGH",     "software": "python",
     "desc": "Python multiprocessing — local privilege escalation on Linux"},
    # Containers
    {"id": "CVE-2019-5736",  "score": 8.6,  "severity": "HIGH",     "software": "docker runc",
     "desc": "runc container escape — host binary overwrite via /proc/self/exe"},
    {"id": "CVE-2022-0492",  "score": 7.0,  "severity": "HIGH",     "software": "linux cgroups",
     "desc": "Linux cgroup privilege escalation — container escape via cgroup v1"},
]


class CVESearch:
    """Search CVE database, check installed packages, and lookup CVE IDs."""

    # ── Search ─────────────────────────────────────────────────────────────────

    def search(self, query: str) -> list[dict]:
        """Search local DB by keyword."""
        q = query.lower()
        return [
            c for c in CVE_DB
            if q in c["software"].lower()
            or q in c["desc"].lower()
            or q in c["id"].lower()
        ]

    def lookup_cve(self, cve_id: str) -> dict | None:
        """Exact CVE ID lookup."""
        cve_id = cve_id.upper().strip()
        for c in CVE_DB:
            if c["id"] == cve_id:
                return c
        return None

    def get_installed_packages(self) -> list[str]:
        """Get list of installed packages (Linux/Debian)."""
        if IS_WINDOWS:
            return []
        pkgs = []
        try:
            out = subprocess.run(
                ["dpkg", "--list"], capture_output=True, text=True, timeout=15
            )
            for line in out.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "ii":
                    pkgs.append(parts[1].split(":")[0].lower())
        except Exception:
            try:
                out = subprocess.run(
                    ["rpm", "-qa", "--queryformat", "%{NAME}\n"],
                    capture_output=True, text=True, timeout=15
                )
                pkgs = [l.strip().lower() for l in out.stdout.splitlines() if l.strip()]
            except Exception:
                pass
        return pkgs

    def check_packages(self) -> list[dict]:
        """Match installed packages against CVE DB."""
        pkgs = self.get_installed_packages()
        if not pkgs:
            return []
        hits = []
        for cve in CVE_DB:
            for sw in cve["software"].split():
                if any(sw.lower() in pkg for pkg in pkgs):
                    hits.append(cve)
                    break
        return hits

    # ── Display ────────────────────────────────────────────────────────────────

    @staticmethod
    def _severity_color(sev: str) -> str:
        return {
            "CRITICAL": Fore.RED + Style.BRIGHT,
            "HIGH":     Fore.RED,
            "MEDIUM":   Fore.YELLOW,
            "LOW":      Fore.GREEN,
        }.get(sev.upper(), Fore.WHITE)

    def _print_cves(self, cves: list[dict]):
        if not cves:
            from .i18n import t
            print(f"  {Fore.GREEN}✓ {t('cve_none')}{Style.RESET_ALL}")
            return
        from .i18n import t
        print(f"\n  {Fore.YELLOW}{len(cves)} {t('cve_found')}{Style.RESET_ALL}\n")
        for c in cves:
            sc = self._severity_color(c["severity"])
            print(f"  {Fore.CYAN}{c['id']}{Style.RESET_ALL}  "
                  f"{sc}[{c['severity']} {c['score']}]{Style.RESET_ALL}")
            print(f"    Software : {c['software']}")
            print(f"    Detail   : {c['desc'][:100]}")
            print()

    def display_search(self, query: str):
        from .i18n import t
        print_section(f"CVE Search — {query}")
        results = self.search(query)
        self._print_cves(results)

    def display_packages(self):
        from .i18n import t
        print_section("Installed Package Vulnerability Check")
        pkgs = self.get_installed_packages()
        if not pkgs:
            print(f"  {Fore.YELLOW}Could not enumerate packages (Linux only).{Style.RESET_ALL}")
            return
        print(f"  {Fore.CYAN}{len(pkgs)} packages found. Matching against CVE DB...{Style.RESET_ALL}\n")
        hits = self.check_packages()
        self._print_cves(hits)

    def display_lookup(self, cve_id: str):
        print_section(f"CVE Lookup — {cve_id}")
        c = self.lookup_cve(cve_id)
        if not c:
            print(f"  {Fore.YELLOW}CVE {cve_id} not in local database.{Style.RESET_ALL}")
            print(f"  {Fore.CYAN}Online: https://nvd.nist.gov/vuln/detail/{cve_id}{Style.RESET_ALL}")
            return
        sc = self._severity_color(c["severity"])
        print(f"  ID       : {Fore.CYAN}{c['id']}{Style.RESET_ALL}")
        print(f"  Severity : {sc}{c['severity']}{Style.RESET_ALL}")
        print(f"  Score    : {sc}{c['score']}{Style.RESET_ALL}")
        print(f"  Software : {c['software']}")
        print(f"  Detail   : {c['desc']}")
        print(f"  NVD Link : {Fore.CYAN}https://nvd.nist.gov/vuln/detail/{c['id']}{Style.RESET_ALL}")

    def run_interactive(self):
        from .i18n import t
        print_header(t("cve_title"))
        print(f"\n  {t('cve_mode')}")
        print(f"  [1] {t('cve_mode_1')}")
        print(f"  [2] {t('cve_mode_2')}")
        print(f"  [3] {t('cve_mode_3')}")
        mode = input(f"  {t('choice')} [1]: ").strip() or "1"

        if mode == "1":
            query = input(f"  {t('cve_query')}").strip()
            if query: self.display_search(query)
        elif mode == "2":
            self.display_packages()
        elif mode == "3":
            cve_id = input(f"  {t('cve_id')}").strip()
            if cve_id: self.display_lookup(cve_id)

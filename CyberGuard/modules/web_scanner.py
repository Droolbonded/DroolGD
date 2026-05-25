"""
DroolGD – Web Vulnerability Scanner Module
HTTP header analysis, SQLi/XSS probes, directory brute force, cookie checks.
"""

import re
import socket
import urllib.request
import urllib.error
import urllib.parse
from colorama import Fore, Style
from .utils import print_header, print_section, logger

# ── Common directories to brute-force ─────────────────────────────────────────
COMMON_DIRS = [
    "admin", "login", "wp-admin", "administrator", "dashboard", "panel",
    "phpmyadmin", "mysql", "db", "database", "backup", "config", "conf",
    "test", "dev", "staging", "old", "upload", "uploads", "files",
    "images", "static", "assets", "js", "css", "api", "v1", "v2",
    "swagger", "api-docs", "docs", "readme", "README", "robots.txt",
    "sitemap.xml", ".env", ".git/config", "server-status", "server-info",
    "phpinfo.php", "info.php", "wp-config.php", "web.config",
    "crossdomain.xml", "clientaccesspolicy.xml", ".htaccess",
]

SECURITY_HEADERS = {
    "Strict-Transport-Security":      "Enforces HTTPS (HSTS)",
    "Content-Security-Policy":        "Prevents XSS/injection (CSP)",
    "X-Frame-Options":                "Prevents clickjacking",
    "X-Content-Type-Options":         "Prevents MIME sniffing",
    "Referrer-Policy":                "Controls referrer info",
    "Permissions-Policy":             "Restricts browser features",
    "X-XSS-Protection":               "Legacy XSS filter",
}

SQLI_PAYLOADS  = ["'", "''", "' OR '1'='1", "' OR 1=1--", "' AND 1=2--",
                   "1' ORDER BY 1--", "1; DROP TABLE users--", "\" OR 1=1--"]
XSS_PAYLOADS   = ['<script>alert(1)</script>', '"><script>alert(1)</script>',
                   "';alert(1)//", '<img src=x onerror=alert(1)>',
                   '<svg/onload=alert(1)>', "javascript:alert(1)"]
SQLI_ERRORS    = ["sql syntax", "mysql_fetch", "ora-", "unclosed quotation",
                   "syntax error", "pg_query", "division by zero",
                   "sqlite3.operationalerror", "warning: mysql"]


class WebScanner:
    """HTTP-based web vulnerability scanner."""

    def __init__(self, timeout: int = 8):
        self.timeout = timeout

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _get(self, url: str, allow_redirects: bool = True) -> tuple[int, dict, str]:
        """Fetch URL. Returns (status_code, headers, body_text)."""
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "DroolGD-Scanner/1.0",
                         "Accept": "text/html,application/xhtml+xml,*/*"}
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read(8192).decode("utf-8", errors="replace")
                return resp.status, dict(resp.headers), body
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers) if e.headers else {}, ""
        except Exception:
            return 0, {}, ""

    def _normalize_url(self, url: str) -> str:
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        return url.rstrip("/")

    # ── Scan Methods ───────────────────────────────────────────────────────────

    def check_headers(self, url: str) -> dict:
        """Analyse HTTP security headers."""
        url = self._normalize_url(url)
        status, headers, body = self._get(url)
        result = {"url": url, "status": status, "missing": [], "present": [],
                  "server": headers.get("Server", ""), "x_powered_by": headers.get("X-Powered-By", "")}

        header_keys_lower = {k.lower(): v for k, v in headers.items()}
        for hdr, desc in SECURITY_HEADERS.items():
            if hdr.lower() in header_keys_lower:
                result["present"].append({"header": hdr, "value": header_keys_lower[hdr.lower()], "desc": desc})
            else:
                result["missing"].append({"header": hdr, "desc": desc})
        return result

    def probe_sqli(self, url: str) -> dict:
        """Basic SQL injection probe on URL parameters."""
        url = self._normalize_url(url)
        findings = []
        for payload in SQLI_PAYLOADS:
            test_url = url + "?id=" + urllib.parse.quote(payload)
            status, _, body = self._get(test_url)
            body_lower = body.lower()
            for err in SQLI_ERRORS:
                if err in body_lower:
                    findings.append({"payload": payload, "error": err, "url": test_url})
                    break
        return {"url": url, "vulnerable": bool(findings), "findings": findings}

    def probe_xss(self, url: str) -> dict:
        """Basic reflected XSS probe."""
        url = self._normalize_url(url)
        findings = []
        for payload in XSS_PAYLOADS:
            test_url = url + "?q=" + urllib.parse.quote(payload)
            status, _, body = self._get(test_url)
            if payload in body:
                findings.append({"payload": payload, "reflected": True, "url": test_url})
        return {"url": url, "vulnerable": bool(findings), "findings": findings}

    def directory_bruteforce(self, url: str, wordlist: list[str] | None = None) -> dict:
        """Brute-force common directories."""
        url = self._normalize_url(url)
        paths = wordlist or COMMON_DIRS
        found = []
        for path in paths:
            test_url = f"{url}/{path}"
            status, headers, _ = self._get(test_url, allow_redirects=False)
            if status in (200, 201, 301, 302, 403):
                found.append({"path": path, "url": test_url, "status": status})
        return {"url": url, "found": found}

    def check_ssl(self, host: str, port: int = 443) -> dict:
        """Quick SSL check — cert validity and expiry."""
        import ssl, datetime
        result = {"host": host, "port": port, "valid": False, "error": ""}
        try:
            ctx = ssl.create_default_context()
            conn = ctx.wrap_socket(socket.socket(), server_hostname=host)
            conn.settimeout(self.timeout)
            conn.connect((host, port))
            cert = conn.getpeercert()
            conn.close()
            expire_str = cert.get("notAfter", "")
            try:
                expire = datetime.datetime.strptime(expire_str, "%b %d %H:%M:%S %Y %Z")
                days_left = (expire - datetime.datetime.utcnow()).days
                result.update({
                    "valid": days_left > 0,
                    "days_left": days_left,
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "issuer":  dict(x[0] for x in cert.get("issuer", [])),
                    "expires": expire_str,
                })
            except Exception:
                result["valid"] = True
        except ssl.SSLCertVerificationError as e:
            result["error"] = f"SSL Verification: {e}"
        except Exception as e:
            result["error"] = str(e)
        return result

    def full_scan(self, url: str) -> dict:
        """Run all web checks."""
        url = self._normalize_url(url)
        return {
            "headers":  self.check_headers(url),
            "sqli":     self.probe_sqli(url),
            "xss":      self.probe_xss(url),
            "dirs":     self.directory_bruteforce(url),
        }

    # ── Display ────────────────────────────────────────────────────────────────

    def display_headers(self, url: str):
        from .i18n import t
        result = self.check_headers(url)
        print_section(f"HTTP Headers — {result['url']} [{result['status']}]")

        if result["server"]:
            print(f"  {Fore.YELLOW}Server: {result['server']}{Style.RESET_ALL}")
        if result["x_powered_by"]:
            print(f"  {Fore.YELLOW}X-Powered-By: {result['x_powered_by']}  ← version disclosure!{Style.RESET_ALL}")

        print(f"\n  {Fore.GREEN}✓ Security Headers Present ({len(result['present'])}):{Style.RESET_ALL}")
        for h in result["present"]:
            print(f"    ✓ {Fore.GREEN}{h['header']}{Style.RESET_ALL}")

        print(f"\n  {Fore.RED}✗ {t('webscan_missing_header')} ({len(result['missing'])}):{Style.RESET_ALL}")
        for h in result["missing"]:
            print(f"    ✗ {Fore.RED}{h['header']}{Style.RESET_ALL}  — {h['desc']}")

        score = int((len(result["present"]) / len(SECURITY_HEADERS)) * 100)
        color = Fore.GREEN if score >= 70 else (Fore.YELLOW if score >= 40 else Fore.RED)
        print(f"\n  Security Score: {color}{score}/100{Style.RESET_ALL}")

    def display_sqli(self, url: str):
        from .i18n import t
        result = self.probe_sqli(url)
        print_section(f"SQLi Probe — {url}")
        if result["vulnerable"]:
            print(f"  {Fore.RED}⚠ {t('webscan_vulnerable')} — SQLi{Style.RESET_ALL}")
            for f in result["findings"]:
                print(f"    Payload: {Fore.RED}{f['payload']}{Style.RESET_ALL}")
                print(f"    Error:   {f['error']}")
        else:
            print(f"  {Fore.GREEN}✓ {t('webscan_safe')} (no DB errors triggered){Style.RESET_ALL}")

    def display_xss(self, url: str):
        from .i18n import t
        result = self.probe_xss(url)
        print_section(f"XSS Probe — {url}")
        if result["vulnerable"]:
            print(f"  {Fore.RED}⚠ {t('webscan_vulnerable')} — Reflected XSS{Style.RESET_ALL}")
            for f in result["findings"]:
                print(f"    Payload reflected: {Fore.RED}{f['payload'][:60]}{Style.RESET_ALL}")
        else:
            print(f"  {Fore.GREEN}✓ {t('webscan_safe')} (payloads not reflected){Style.RESET_ALL}")

    def display_dirbrute(self, url: str):
        from .i18n import t
        result = self.directory_bruteforce(url)
        print_section(f"Directory Brute Force — {url}")
        if result["found"]:
            print(f"  {Fore.YELLOW}Found {len(result['found'])} paths:{Style.RESET_ALL}")
            for entry in result["found"]:
                status_color = Fore.GREEN if entry["status"] == 200 else Fore.YELLOW
                print(f"    {status_color}[{entry['status']}]{Style.RESET_ALL} {entry['url']}")
        else:
            print(f"  {Fore.GREEN}✓ No accessible paths found.{Style.RESET_ALL}")

    def run_interactive(self):
        from .i18n import t
        print_header(t("webscan_title"))
        url = input(f"  {t('webscan_url')}").strip()
        if not url:
            print(f"  {Fore.RED}No URL provided.{Style.RESET_ALL}")
            return

        print(f"\n  {t('webscan_mode')}")
        print(f"  [1] {t('webscan_mode_1')}")
        print(f"  [2] {t('webscan_mode_2')}")
        print(f"  [3] {t('webscan_mode_3')}")
        print(f"  [4] {t('webscan_mode_4')}")
        print(f"  [5] {t('webscan_mode_5')}")
        mode = input(f"  {t('choice')} [5]: ").strip() or "5"

        if mode == "1" or mode == "5":
            print(f"\n  {Fore.CYAN}→ HTTP Headers...{Style.RESET_ALL}")
            self.display_headers(url)
        if mode == "2" or mode == "5":
            print(f"\n  {Fore.CYAN}→ SQL Injection...{Style.RESET_ALL}")
            self.display_sqli(url)
        if mode == "3" or mode == "5":
            print(f"\n  {Fore.CYAN}→ XSS...{Style.RESET_ALL}")
            self.display_xss(url)
        if mode == "4" or mode == "5":
            print(f"\n  {Fore.CYAN}→ Directory Brute Force...{Style.RESET_ALL}")
            self.display_dirbrute(url)

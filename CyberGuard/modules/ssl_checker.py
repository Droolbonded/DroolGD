"""
DroolGD – SSL/TLS Certificate Checker Module
Certificate info, expiry, protocol support, cipher analysis.
"""

import ssl
import socket
import datetime
from colorama import Fore, Style
from .utils import print_header, print_section, logger

WEAK_CIPHERS = [
    "RC4", "DES", "3DES", "NULL", "EXPORT", "ADH", "AECDH",
    "MD5", "CBC", "SEED", "IDEA",
]

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}

WELL_KNOWN_CAS = {
    "DigiCert", "Let's Encrypt", "Comodo", "GlobalSign", "GeoTrust",
    "Thawte", "VeriSign", "Symantec", "Entrust", "Sectigo",
    "Amazon", "Google Trust", "Microsoft", "ISRG",
}


class SSLChecker:
    """Inspect SSL/TLS certificates and protocol support."""

    def __init__(self, timeout: int = 10):
        self.timeout = timeout

    # ── Certificate Info ───────────────────────────────────────────────────────

    def get_cert_info(self, host: str, port: int = 443) -> dict:
        result = {
            "host": host, "port": port,
            "valid": False, "expired": False,
            "days_left": None, "error": None,
            "subject": {}, "issuer": {},
            "expires": "", "issued": "",
            "san": [], "version": "",
            "cipher": "", "protocol": "",
            "self_signed": False, "trusted_ca": False,
            "warnings": [], "score": "F",
        }
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED

            raw_sock = socket.create_connection((host, port), timeout=self.timeout)
            ssl_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            cert = ssl_sock.getpeercert()
            cipher_info = ssl_sock.cipher()
            proto = ssl_sock.version()
            ssl_sock.close()
            raw_sock.close()

            # Parse expiry
            expire_str = cert.get("notAfter", "")
            issued_str = cert.get("notBefore", "")
            try:
                expire = datetime.datetime.strptime(expire_str, "%b %d %H:%M:%S %Y %Z")
                issued = datetime.datetime.strptime(issued_str, "%b %d %H:%M:%S %Y %Z")
                days_left = (expire - datetime.datetime.utcnow()).days
                result.update({
                    "expires": expire.strftime("%Y-%m-%d"),
                    "issued":  issued.strftime("%Y-%m-%d"),
                    "days_left": days_left,
                    "expired": days_left <= 0,
                    "valid": days_left > 0,
                })
                if days_left < 30:
                    result["warnings"].append(f"Certificate expires in {days_left} days!")
            except Exception:
                pass

            # Subject / Issuer
            subj = dict(x[0] for x in cert.get("subject", []))
            issr = dict(x[0] for x in cert.get("issuer", []))
            result["subject"] = subj
            result["issuer"]  = issr
            result["self_signed"] = subj == issr

            # SAN
            san_list = [v for typ, v in cert.get("subjectAltName", []) if typ == "DNS"]
            result["san"] = san_list[:10]

            # Cipher / Protocol
            if cipher_info:
                result["cipher"]   = cipher_info[0] or ""
                result["protocol"] = cipher_info[1] or proto or ""

            # Trusted CA
            org = issr.get("organizationName", "")
            result["trusted_ca"] = any(ca in org for ca in WELL_KNOWN_CAS)

            # Weak cipher/protocol warnings
            for wc in WEAK_CIPHERS:
                if wc.lower() in result["cipher"].lower():
                    result["warnings"].append(f"Weak cipher: {result['cipher']}")
                    break
            if result["protocol"] in WEAK_PROTOCOLS:
                result["warnings"].append(f"Weak protocol: {result['protocol']}")

            # Score
            result["score"] = self._grade(result)

        except ssl.SSLCertVerificationError as e:
            result["error"] = f"Certificate verification failed: {e}"
        except ssl.CertificateError as e:
            result["error"] = f"Certificate error: {e}"
        except ConnectionRefusedError:
            result["error"] = f"Connection refused on port {port}"
        except socket.timeout:
            result["error"] = "Connection timed out"
        except Exception as e:
            result["error"] = str(e)

        return result

    def _grade(self, r: dict) -> str:
        if r["error"]:
            return "F"
        score = 100
        if r["expired"]:          score -= 50
        if r["self_signed"]:      score -= 30
        if r["warnings"]:         score -= 10 * len(r["warnings"])
        if r["days_left"] and r["days_left"] < 30: score -= 15
        if score >= 90: return "A+"
        if score >= 80: return "A"
        if score >= 70: return "B"
        if score >= 50: return "C"
        if score >= 30: return "D"
        return "F"

    def check_protocol_support(self, host: str, port: int = 443) -> dict:
        """Test which TLS protocols the server accepts."""
        protocols = {}
        test_map = {
            "TLSv1":   ssl.PROTOCOL_TLS_CLIENT,
            "TLSv1.2": ssl.PROTOCOL_TLS_CLIENT,
            "TLSv1.3": ssl.PROTOCOL_TLS_CLIENT,
        }
        # Just check what the server negotiates
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = socket.create_connection((host, port), timeout=self.timeout)
            wrapped = ctx.wrap_socket(raw, server_hostname=host)
            protocols[wrapped.version()] = True
            wrapped.close()
            raw.close()
        except Exception:
            pass
        return protocols

    # ── Display ────────────────────────────────────────────────────────────────

    def display_cert(self, host: str, port: int = 443):
        from .i18n import t
        print_header(t("ssl_title"))
        print(f"  {Fore.CYAN}Checking {host}:{port}...{Style.RESET_ALL}\n")
        r = self.get_cert_info(host, port)

        if r["error"]:
            print(f"  {Fore.RED}✗ Error: {r['error']}{Style.RESET_ALL}")
            return

        # Validity
        valid_color = Fore.GREEN if r["valid"] and not r["expired"] else Fore.RED
        valid_text  = t("ssl_valid") if r["valid"] else t("ssl_expired")
        print(f"  {valid_color}{'●'} {valid_text}{Style.RESET_ALL}")

        # Days left
        if r["days_left"] is not None:
            dl_color = Fore.GREEN if r["days_left"] > 30 else (Fore.YELLOW if r["days_left"] > 0 else Fore.RED)
            print(f"  {t('ssl_expiry')}: {dl_color}{r['expires']} ({r['days_left']} days){Style.RESET_ALL}")

        # Subject / Issuer
        cn = r["subject"].get("commonName", "?")
        org = r["issuer"].get("organizationName", "?")
        print(f"  {t('ssl_subject')}: {Fore.WHITE}{cn}{Style.RESET_ALL}")
        print(f"  {t('ssl_issuer')}: {Fore.WHITE}{org}{Style.RESET_ALL}")

        # Self-signed
        if r["self_signed"]:
            print(f"  {Fore.RED}⚠ Self-signed certificate!{Style.RESET_ALL}")

        # Protocol / Cipher
        if r["protocol"]:
            proto_color = Fore.RED if r["protocol"] in WEAK_PROTOCOLS else Fore.GREEN
            print(f"  Protocol: {proto_color}{r['protocol']}{Style.RESET_ALL}")
        if r["cipher"]:
            is_weak = any(w.lower() in r["cipher"].lower() for w in WEAK_CIPHERS)
            c_color = Fore.RED if is_weak else Fore.GREEN
            print(f"  Cipher:   {c_color}{r['cipher']}{Style.RESET_ALL}")

        # SAN
        if r["san"]:
            print(f"  SANs: {Fore.CYAN}{', '.join(r['san'][:5])}{Style.RESET_ALL}")

        # Grade
        grade_colors = {"A+": Fore.GREEN + Style.BRIGHT, "A": Fore.GREEN,
                        "B": Fore.YELLOW, "C": Fore.YELLOW,
                        "D": Fore.RED, "F": Fore.RED + Style.BRIGHT}
        gc = grade_colors.get(r["score"], Fore.WHITE)
        print(f"\n  {t('ssl_grade')}: {gc}{r['score']}{Style.RESET_ALL}")

        # Warnings
        if r["warnings"]:
            print(f"\n  {Fore.YELLOW}Warnings:{Style.RESET_ALL}")
            for w in r["warnings"]:
                print(f"    ⚠ {Fore.YELLOW}{w}{Style.RESET_ALL}")
        elif not r["expired"] and not r["self_signed"]:
            print(f"\n  {Fore.GREEN}✓ {t('ssl_ok')}{Style.RESET_ALL}")

    def run_interactive(self):
        from .i18n import t
        print_header(t("ssl_title"))
        host = input(f"  {t('ssl_host')}").strip()
        if not host:
            print(f"  {Fore.RED}No host provided.{Style.RESET_ALL}")
            return
        port_raw = input(f"  {t('ssl_port')}").strip() or "443"
        try:
            port = int(port_raw)
        except ValueError:
            port = 443
        self.display_cert(host, port)

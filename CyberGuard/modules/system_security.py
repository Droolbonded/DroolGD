"""
DroolGD – System Security Module
Firewall status, AV detection, admin accounts, RDP, USB, proxy/DNS,
Windows Update checks, and insecure configuration detection.
"""

import os
import re
import subprocess
import platform
from tabulate import tabulate
from colorama import Fore, Style

from .utils import (
    CONFIG, logger, print_header, print_section,
    now_str, save_scan, save_alert, IS_WINDOWS, IS_LINUX
)


def _run(cmd: list[str], timeout: int = 10) -> str:
    """Run a subprocess and return stdout, silencing errors."""
    try:
        return subprocess.check_output(
            cmd, text=True, stderr=subprocess.DEVNULL, timeout=timeout
        )
    except (subprocess.SubprocessError, FileNotFoundError, PermissionError):
        return ""


class SystemSecurity:
    """Evaluates the local system's security posture."""

    def __init__(self):
        self.findings: list[dict] = []

    def _add_finding(self, severity: str, category: str, message: str, detail: str = "") -> None:
        self.findings.append({
            "severity": severity,
            "category": category,
            "message":  message,
            "detail":   detail,
        })
        if severity in ("CRITICAL", "HIGH", "WARNING"):
            save_alert(severity, category, message, detail)

    # ── Firewall ──────────────────────────────────────────────────────────

    def check_firewall(self) -> dict:
        """Check if the system firewall is active."""
        status = {"enabled": False, "details": ""}
        if IS_WINDOWS:
            out = _run(["netsh", "advfirewall", "show", "currentprofile"])
            if "ON" in out.upper():
                status["enabled"] = True
                status["details"] = "Windows Firewall: ACTIVE"
            else:
                status["details"] = "Windows Firewall: INACTIVE"
                self._add_finding("CRITICAL", "FIREWALL", "Windows Firewall is disabled!")
        else:
            # Try ufw
            ufw = _run(["ufw", "status"])
            if "active" in ufw.lower():
                status["enabled"] = True
                status["details"] = "UFW: ACTIVE"
            else:
                # Try iptables
                ipt = _run(["iptables", "-L", "-n"])
                if ipt.strip() and "Chain INPUT" in ipt:
                    status["enabled"] = True
                    status["details"] = "iptables rules present"
                else:
                    # Try nftables
                    nft = _run(["nft", "list", "ruleset"])
                    if nft.strip():
                        status["enabled"] = True
                        status["details"] = "nftables rules present"
                    else:
                        status["details"] = "No active firewall detected"
                        self._add_finding("WARNING", "FIREWALL",
                                          "No active firewall detected (ufw/iptables/nftables).")
        return status

    # ── Antivirus ─────────────────────────────────────────────────────────

    def check_antivirus(self) -> list[dict]:
        """Detect installed antivirus / endpoint protection tools."""
        av_list = []
        if IS_WINDOWS:
            out = _run(["powershell", "-Command",
                        "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | "
                        "Select-Object displayName, productState | ConvertTo-Json"])
            if out:
                import json
                try:
                    data = json.loads(out)
                    if isinstance(data, dict):
                        data = [data]
                    for av in data:
                        av_list.append({
                            "name":    av.get("displayName", "Unknown"),
                            "state":   hex(av.get("productState", 0)),
                        })
                except Exception:
                    pass
        else:
            candidates = {
                "clamav":      ["clamscan", "--version"],
                "rkhunter":    ["rkhunter", "--version"],
                "chkrootkit":  ["chkrootkit", "-V"],
                "maldet":      ["maldet", "--version"],
                "aide":        ["aide", "--version"],
                "tripwire":    ["tripwire", "--version"],
            }
            for name, cmd in candidates.items():
                out = _run(cmd)
                if out:
                    av_list.append({"name": name, "state": "present"})

        if not av_list:
            self._add_finding("WARNING", "ANTIVIRUS",
                               "No antivirus / endpoint protection detected.")
        return av_list

    # ── Windows Defender ──────────────────────────────────────────────────

    def check_windows_defender(self) -> dict:
        status = {"available": IS_WINDOWS, "enabled": False, "details": "N/A"}
        if IS_WINDOWS:
            out = _run(["powershell", "-Command",
                        "Get-MpComputerStatus | Select-Object AMServiceEnabled,RealTimeProtectionEnabled | ConvertTo-Json"])
            if out:
                import json
                try:
                    data = json.loads(out)
                    status["enabled"] = data.get("RealTimeProtectionEnabled", False)
                    status["details"] = str(data)
                    if not status["enabled"]:
                        self._add_finding("HIGH", "DEFENDER",
                                          "Windows Defender Real-Time Protection is disabled!")
                except Exception:
                    pass
        return status

    # ── System Updates ────────────────────────────────────────────────────

    def check_system_updates(self) -> dict:
        result = {"pending": None, "details": ""}
        if IS_WINDOWS:
            result["details"] = "Run Windows Update manually to check for pending updates."
        else:
            if os.path.exists("/usr/bin/apt"):
                out = _run(["apt-get", "-s", "upgrade"], timeout=30)
                upgradeable = len([l for l in out.splitlines() if l.startswith("Inst ")])
                result["pending"] = upgradeable
                result["details"] = f"{upgradeable} package(s) can be upgraded (apt)"
                if upgradeable > 0:
                    self._add_finding("WARNING", "UPDATES",
                                      f"{upgradeable} pending system updates.")
            elif os.path.exists("/usr/bin/yum"):
                out = _run(["yum", "check-update", "--quiet"], timeout=30)
                result["details"] = "yum check-update output available"
            else:
                result["details"] = "Unknown package manager"
        return result

    # ── Admin Accounts ────────────────────────────────────────────────────

    def list_admin_accounts(self) -> list[str]:
        admins = []
        if IS_WINDOWS:
            out = _run(["net", "localgroup", "administrators"])
            lines = out.splitlines()
            capture = False
            for line in lines:
                if "---" in line:
                    capture = not capture
                elif capture and line.strip():
                    admins.append(line.strip())
        else:
            # UID 0 users + sudo group
            try:
                with open("/etc/passwd") as f:
                    for line in f:
                        parts = line.split(":")
                        if len(parts) > 2 and parts[2] == "0":
                            admins.append(parts[0])
            except OSError:
                pass
            sudo_out = _run(["getent", "group", "sudo"])
            if sudo_out:
                members = sudo_out.strip().split(":")[-1]
                admins.extend([m for m in members.split(",") if m])
            wheel_out = _run(["getent", "group", "wheel"])
            if wheel_out:
                members = wheel_out.strip().split(":")[-1]
                admins.extend([m for m in members.split(",") if m])
        unique = list(dict.fromkeys(admins))
        if len(unique) > 3:
            self._add_finding("WARNING", "ACCOUNTS",
                               f"Unusually high number of admin accounts: {len(unique)}")
        return unique

    # ── RDP Status ────────────────────────────────────────────────────────

    def check_rdp(self) -> dict:
        status = {"enabled": False, "details": ""}
        if IS_WINDOWS:
            out = _run(["reg", "query",
                        r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
                        "/v", "fDenyTSConnections"])
            if "0x0" in out.lower():
                status["enabled"] = True
                status["details"] = "RDP is ENABLED"
                self._add_finding("WARNING", "RDP",
                                  "RDP (Remote Desktop) is enabled — ensure it's intentional.")
            else:
                status["details"] = "RDP is disabled"
        else:
            import socket
            with socket.socket() as s:
                s.settimeout(0.5)
                status["enabled"] = s.connect_ex(("127.0.0.1", 3389)) == 0
            status["details"] = "Port 3389 " + ("OPEN" if status["enabled"] else "closed")
            if status["enabled"]:
                self._add_finding("WARNING", "RDP", "Port 3389 (RDP) is open on this host.")
        return status

    # ── USB Devices ───────────────────────────────────────────────────────

    def list_usb_devices(self) -> list[str]:
        devices = []
        if IS_WINDOWS:
            out = _run(["wmic", "path", "win32_pnpentity",
                        "where", "description like '%USB%'", "get", "description"])
            devices = [l.strip() for l in out.splitlines() if l.strip() and l.strip() != "Description"]
        else:
            out = _run(["lsusb"])
            devices = [l.strip() for l in out.splitlines() if l.strip()]
        return devices

    # ── Proxy / DNS Config ────────────────────────────────────────────────

    def check_proxy_settings(self) -> dict:
        settings = {}
        for var in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "no_proxy"):
            val = os.environ.get(var)
            if val:
                settings[var] = val
        if IS_WINDOWS:
            out = _run(["reg", "query",
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"])
            if "ProxyEnable" in out and "0x1" in out:
                settings["Windows_IE_Proxy"] = "Enabled"
        if settings:
            self._add_finding("INFO", "PROXY",
                               f"Proxy settings detected: {list(settings.keys())}")
        return settings

    # ── SSH Keys / Config ─────────────────────────────────────────────────

    def check_ssh_config(self) -> list[dict]:
        issues = []
        ssh_cfg = "/etc/ssh/sshd_config"
        if not IS_WINDOWS and os.path.exists(ssh_cfg):
            try:
                with open(ssh_cfg) as f:
                    content = f.read()
                checks = {
                    "PermitRootLogin yes":       ("HIGH", "SSH root login is permitted!"),
                    "PasswordAuthentication yes": ("WARNING", "SSH password authentication enabled (key-only is safer)."),
                    "PermitEmptyPasswords yes":   ("CRITICAL", "SSH empty passwords are permitted!"),
                    "X11Forwarding yes":          ("INFO", "SSH X11 forwarding is enabled."),
                }
                for pattern, (sev, msg) in checks.items():
                    if re.search(pattern, content, re.IGNORECASE):
                        issues.append({"severity": sev, "message": msg})
                        self._add_finding(sev, "SSH", msg)
            except OSError:
                pass
        return issues

    # ── SUID Binaries ─────────────────────────────────────────────────────

    def check_suid_binaries(self, max_results: int = 50) -> list[str]:
        """Find SUID/SGID binaries on Linux (common privilege escalation vectors)."""
        if IS_WINDOWS:
            return []
        out = _run(["find", "/", "-perm", "/6000", "-type", "f",
                    "-not", "-path", "*/proc/*"], timeout=30)
        bins = [l.strip() for l in out.splitlines() if l.strip()]
        expected_suid = {
            "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/passwd",
            "/usr/bin/newgrp", "/usr/bin/gpasswd", "/bin/ping",
            "/usr/bin/pkexec", "/usr/sbin/pppd",
        }
        unexpected = [b for b in bins if b not in expected_suid]
        if unexpected:
            self._add_finding("WARNING", "SUID",
                               f"Unexpected SUID binaries found: {len(unexpected)}")
        return bins[:max_results]

    # ── Insecure Configurations ───────────────────────────────────────────

    def check_insecure_configs(self) -> list[dict]:
        issues = []
        # Check for world-writable directories in PATH
        path_dirs = os.environ.get("PATH", "").split(":")
        for d in path_dirs:
            if os.path.exists(d):
                try:
                    mode = os.stat(d).st_mode
                    import stat
                    if mode & stat.S_IWOTH:
                        msg = f"World-writable directory in PATH: {d}"
                        issues.append({"severity": "HIGH", "message": msg})
                        self._add_finding("HIGH", "CONFIG", msg)
                except OSError:
                    pass
        # Check /tmp permissions
        if IS_LINUX:
            try:
                import stat
                tmp_stat = os.stat("/tmp")
                if not (tmp_stat.st_mode & stat.S_ISVTX):
                    msg = "/tmp does not have sticky bit set"
                    issues.append({"severity": "WARNING", "message": msg})
                    self._add_finding("WARNING", "CONFIG", msg)
            except OSError:
                pass
        return issues

    # ── Full Scan ─────────────────────────────────────────────────────────

    def display_full_check(self) -> dict:
        print_header("SYSTEM SECURITY CHECK")
        self.findings = []

        print_section("Firewall")
        fw = self.check_firewall()
        color = Fore.GREEN if fw["enabled"] else Fore.RED
        print(f"  {color}{'✓' if fw['enabled'] else '✗'} {fw['details']}{Style.RESET_ALL}")

        print_section("Antivirus")
        av = self.check_antivirus()
        if av:
            for a in av:
                print(f"  {Fore.GREEN}✓ {a['name']} ({a['state']}){Style.RESET_ALL}")
        else:
            print(f"  {Fore.RED}✗ No AV detected{Style.RESET_ALL}")

        print_section("Admin Accounts")
        admins = self.list_admin_accounts()
        print(f"  Found {len(admins)} admin account(s): {', '.join(admins[:10]) or 'N/A'}")

        print_section("RDP Status")
        rdp = self.check_rdp()
        color = Fore.RED if rdp["enabled"] else Fore.GREEN
        print(f"  {color}{rdp['details']}{Style.RESET_ALL}")

        print_section("System Updates")
        upd = self.check_system_updates()
        print(f"  {upd['details']}")

        print_section("USB Devices")
        usb = self.list_usb_devices()
        print(f"  {len(usb)} USB device(s) connected")
        for d in usb[:5]:
            print(f"    → {d}")

        print_section("Proxy Settings")
        proxy = self.check_proxy_settings()
        if proxy:
            for k, v in proxy.items():
                print(f"  {Fore.YELLOW}{k}: {v}{Style.RESET_ALL}")
        else:
            print(f"  {Fore.GREEN}No proxy configured.{Style.RESET_ALL}")

        if not IS_WINDOWS:
            print_section("SSH Configuration")
            ssh = self.check_ssh_config()
            if ssh:
                for issue in ssh:
                    color = Fore.RED if issue["severity"] == "CRITICAL" else Fore.YELLOW
                    print(f"  {color}⚠ [{issue['severity']}] {issue['message']}{Style.RESET_ALL}")
            else:
                print(f"  {Fore.GREEN}✓ No critical SSH issues found.{Style.RESET_ALL}")

        print_section("Insecure Configurations")
        misconfigs = self.check_insecure_configs()
        if misconfigs:
            for m in misconfigs:
                print(f"  {Fore.YELLOW}⚠ {m['message']}{Style.RESET_ALL}")
        else:
            print(f"  {Fore.GREEN}✓ No insecure configurations detected.{Style.RESET_ALL}")

        print_section("Summary")
        critical = sum(1 for f in self.findings if f["severity"] == "CRITICAL")
        warnings  = sum(1 for f in self.findings if f["severity"] == "WARNING")
        level = "CRITICAL" if critical else ("WARNING" if warnings else "SAFE")
        icon = "🔴" if critical else ("🟡" if warnings else "🟢")
        print(f"\n  {icon} Threat Level: {level}")
        print(f"  Critical: {critical}  |  Warnings: {warnings}  |  Total findings: {len(self.findings)}")

        save_scan("SYSTEM_SECURITY", len(self.findings), level,
                  f"System security check: {critical} critical, {warnings} warnings.")
        return {"findings": self.findings, "threat_level": level}

    def run_full_scan(self) -> dict:
        return self.display_full_check()

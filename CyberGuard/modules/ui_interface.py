"""
DroolGD v1.0 – Interactive UI Module
Full bilingual (EN/TR) interactive CLI with all security tools.
"""

import os
import sys
import time
import threading
from colorama import Fore, Style, init

from .utils import CONFIG, logger, print_header, print_section, IS_WINDOWS
from .i18n  import t, get_lang, lang_select_prompt

init(autoreset=True)

BANNER = r"""
   ____                   _  ____ ____
  |  _ \ _ __ ___   ___  | |/ ___|  _ \
  | | | | '__/ _ \ / _ \ | | |  _| | | |
  | |_| | | | (_) | (_) || | |_| | |_| |
  |____/|_|  \___/ \___(_)_|\____|____/

   DroolGD  v1.0  |  Cybersecurity Platform
   ─────────────────────────────────────────
"""


def _clear():
    os.system("cls" if IS_WINDOWS else "clear")


def _input(prompt: str = "") -> str:
    try:
        return input(prompt).strip()
    except (KeyboardInterrupt, EOFError):
        return ""


def _menu_line(num: str, key: str) -> str:
    """Format a numbered menu line."""
    return f"  [{num:<2}] {t(key)}"


class InteractiveUI:
    """Full bilingual CLI menu for DroolGD."""

    def __init__(self):
        self._proc    = None
        self._net     = None
        self._file    = None
        self._sys     = None
        self._mal     = None
        self._netana  = None
        self._crypto  = None
        self._log     = None
        self._anomaly = None
        self._dash    = None
        # New tools (lazy)
        self._advscan = None
        self._webscan = None
        self._recon   = None
        self._ssl     = None
        self._cve     = None

    # ── Module accessors ──────────────────────────────────────────────────────

    def _p(self):
        if not self._proc:
            from .process_monitor import ProcessMonitor
            self._proc = ProcessMonitor()
        return self._proc

    def _n(self):
        if not self._net:
            from .network_monitor import NetworkMonitor
            self._net = NetworkMonitor()
        return self._net

    def _f(self):
        if not self._file:
            from .file_monitor import FileMonitor
            self._file = FileMonitor()
        return self._file

    def _s(self):
        if not self._sys:
            from .system_security import SystemSecurity
            self._sys = SystemSecurity()
        return self._sys

    def _m(self):
        if not self._mal:
            from .malware_detector import MalwareDetector
            self._mal = MalwareDetector()
        return self._mal

    def _na(self):
        if not self._netana:
            from .network_analyzer import NetworkAnalyzer
            self._netana = NetworkAnalyzer()
        return self._netana

    def _c(self):
        if not self._crypto:
            from .crypto_tools import CryptoTools
            self._crypto = CryptoTools()
        return self._crypto

    def _l(self):
        if not self._log:
            from .log_analyzer import LogAnalyzer
            self._log = LogAnalyzer()
        return self._log

    def _an(self):
        if not self._anomaly:
            from .anomaly_detector import AnomalyDetector
            self._anomaly = AnomalyDetector()
        return self._anomaly

    def _d(self):
        if not self._dash:
            from .dashboard import Dashboard
            self._dash = Dashboard()
        return self._dash

    def _adv(self):
        if not self._advscan:
            from .advanced_scanner import AdvancedScanner
            self._advscan = AdvancedScanner()
        return self._advscan

    def _ws(self):
        if not self._webscan:
            from .web_scanner import WebScanner
            self._webscan = WebScanner()
        return self._webscan

    def _rc(self):
        if not self._recon:
            from .net_recon import NetRecon
            self._recon = NetRecon()
        return self._recon

    def _ssl_c(self):
        if not self._ssl:
            from .ssl_checker import SSLChecker
            self._ssl = SSLChecker()
        return self._ssl

    def _cve_c(self):
        if not self._cve:
            from .cve_search import CVESearch
            self._cve = CVESearch()
        return self._cve

    # ── Main menu ─────────────────────────────────────────────────────────────

    def _print_main_menu(self):
        lang_flag = "🇬🇧" if get_lang() == "en" else "🇹🇷"
        print(f"{Fore.CYAN}{'═' * 58}{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}{t('menu_title')}  {lang_flag}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─' * 58}{Style.RESET_ALL}")

        sections = [
            ("── Monitoring ─────────────────────────────────────", [
                ("1",  "menu_1"),
                ("14", "menu_14"),
            ]),
            ("── Scanning ────────────────────────────────────────", [
                ("2",  "menu_2"),
                ("3",  "menu_3"),
                ("4",  "menu_4"),
                ("5",  "menu_5"),
                ("6",  "menu_6"),
                ("7",  "menu_7"),
                ("8",  "menu_8"),
                ("9",  "menu_9"),
            ]),
            ("── Extra Tools ─────────────────────────────────────", [
                ("16", "menu_16"),
                ("17", "menu_17"),
                ("18", "menu_18"),
                ("19", "menu_19"),
                ("20", "menu_20"),
            ]),
            ("── Utilities ───────────────────────────────────────", [
                ("10", "menu_10"),
                ("11", "menu_11"),
                ("12", "menu_12"),
                ("13", "menu_13"),
                ("15", "menu_15"),
                ("21", "menu_21"),
            ]),
        ]

        for section_title, items in sections:
            print(f"  {Fore.CYAN}{section_title}{Style.RESET_ALL}")
            for num, key in items:
                print(f"  {Fore.WHITE}[{num:<2}]{Style.RESET_ALL} {t(key)}")
            print()

        print(f"  {Fore.RED}[0 ]{Style.RESET_ALL} {t('menu_0')}")
        print(f"{Fore.CYAN}{'═' * 58}{Style.RESET_ALL}")

    def run(self):
        """Start the interactive CLI."""
        _clear()
        print(Fore.CYAN + BANNER + Style.RESET_ALL)

        while True:
            self._print_main_menu()
            choice = _input(f"  {Fore.YELLOW}{t('select_option')}{Style.RESET_ALL}")

            if choice == "0":
                print(f"\n  {Fore.CYAN}{t('goodbye')}{Style.RESET_ALL}\n")
                sys.exit(0)

            elif choice == "1":  self._d().display_live()
            elif choice == "2":  self._full_scan()
            elif choice == "3":  self._process_menu()
            elif choice == "4":  self._n().display_connections(); self._n().display_port_scan()
            elif choice == "5":  self._f().run_full_scan()
            elif choice == "6":  self._s().run_full_scan()
            elif choice == "7":  self._m().run_full_scan()
            elif choice == "8":  self._na().run_full_scan()
            elif choice == "9":  self._l().run_full_scan()
            elif choice == "10": self._crypto_menu()
            elif choice == "11": self._anomaly_menu()
            elif choice == "12": self._report_menu()
            elif choice == "13": self._l().display_alert_history()
            elif choice == "14": self._live_monitor()
            elif choice == "15": self._launch_web()
            elif choice == "16": self._adv().run_interactive()
            elif choice == "17": self._ws().run_interactive()
            elif choice == "18": self._rc().run_interactive()
            elif choice == "19": self._ssl_c().run_interactive()
            elif choice == "20": self._cve_c().run_interactive()
            elif choice == "21": self._change_language()
            else:
                print(f"  {Fore.RED}{t('invalid_option')}{Style.RESET_ALL}")

            _input(f"\n  {Fore.YELLOW}{t('press_enter')}{Style.RESET_ALL}")

    # ── Sub-menus ─────────────────────────────────────────────────────────────

    def _process_menu(self):
        print_header(t("proc_menu_title"))
        print(f"  [1] {t('proc_1')}")
        print(f"  [2] {t('proc_2')}")
        print(f"  [3] {t('proc_3')}")
        print(f"  [4] {t('proc_4')}")
        print(f"  [5] {t('proc_5')}")
        print(f"  [6] {t('proc_6')}")
        print(f"  [7] {t('proc_7')}")
        ch = _input(f"  {t('choice')}: ")

        if   ch == "1": self._p().display_all("cpu")
        elif ch == "2": self._p().display_all("mem")
        elif ch == "3": self._p().display_suspicious()
        elif ch == "4":
            root = _input(f"  {t('proc_root_pid')}")
            tree = self._p().get_process_tree(int(root) if root.isdigit() else None)
            self._p().print_process_tree(tree)
        elif ch == "5":
            q = _input(f"  {t('proc_search')}")
            results = self._p().search_processes(q)
            print(f"\n  {len(results)} {t('proc_found')}:")
            for r in results[:20]:
                print(f"    [{r['pid']}] {r['name']} — {r.get('exe','')[:60]}")
        elif ch == "6":
            pid = _input(f"  {t('proc_pid_kill')}")
            if pid.isdigit():
                force = _input(f"  {t('proc_force')}").lower() in ("y", "e")
                ok = self._p().kill_process(int(pid), force=force)
                print(f"  {Fore.GREEN if ok else Fore.RED}{t('success') if ok else t('failed')}{Style.RESET_ALL}")
        elif ch == "7":
            pid = _input(f"  {t('proc_pid_detail')}")
            if pid.isdigit():
                self._p().display_process_detail(int(pid))

    def _crypto_menu(self):
        while True:
            print_header(t("crypto_menu_title"))
            print(f"  [1] {t('crypto_1')}")
            print(f"  [2] {t('crypto_2')}")
            print(f"  [3] {t('crypto_3')}")
            print(f"  [4] {t('crypto_4')}")
            print(f"  [5] {t('crypto_5')}")
            print(f"  [6] {t('crypto_6')}")
            ch = _input(f"  {t('choice')}: ")

            if ch == "1":
                path = _input(f"  {t('crypto_file_path')}")
                if path: self._c().display_file_hashes(path)
            elif ch == "2":
                text = _input(f"  {t('crypto_text')}")
                hashes = self._c().hash_string(text)
                for algo, val in hashes.items():
                    print(f"  {Fore.CYAN}{algo.upper():<8}{Style.RESET_ALL} {val}")
            elif ch == "3":
                import getpass
                try:
                    pwd = getpass.getpass(f"  {t('crypto_password')}")
                except Exception:
                    pwd = _input(f"  {t('crypto_password')}")
                self._c().display_password_strength(pwd)
            elif ch == "4":
                h    = _input(f"  {t('crypto_hash_input')}")
                algo = _input(f"  {t('crypto_algorithm')}") or "md5"
                result = self._c().crack_hash_simulation(h, algo)
                if result["cracked"]:
                    print(f"  {Fore.RED}⚠ {t('crypto_cracked')}: {result['password']}{Style.RESET_ALL}")
                else:
                    print(f"  {Fore.GREEN}{t('crypto_not_cracked')}{Style.RESET_ALL}")
                print(f"  {t('crypto_attempts')}: {result['attempts']}")
            elif ch == "5":
                d = _input(f"  {t('crypto_directory')}") or "/tmp"
                self._c().display_encrypted_scan(d)
            elif ch == "6":
                break

    def _anomaly_menu(self):
        print_header(t("anomaly_menu_title"))
        print(f"  [1] {t('anomaly_1')}")
        print(f"  [2] {t('anomaly_2')}")
        print(f"  [3] {t('anomaly_3')}")
        print(f"  [4] {t('anomaly_4')}")
        print(f"  [5] {t('anomaly_5')}")
        ch = _input(f"  {t('choice')}: ")

        if   ch == "1": self._an().display_current_score()
        elif ch == "2":
            dur = _input(f"  {t('anomaly_duration')}")
            self._an().collect_baseline(int(dur) if dur.isdigit() else 60)
        elif ch == "3": self._an().train()
        elif ch == "4": self._an().run_continuous_monitoring(300, 10)
        elif ch == "5": self._an().display_model_status()

    def _report_menu(self):
        print_header(t("report_menu_title"))
        print(f"  [1] {t('report_1')}")
        print(f"  [2] {t('report_2')}")
        print(f"  [3] {t('report_3')}")
        print(f"  [4] {t('report_4')}")
        print(f"  [5] {t('report_5')}")
        ch = _input(f"  {t('choice')}: ")
        fmt_map = {"1": "html", "2": "pdf", "3": "excel", "4": "json"}
        if ch in fmt_map:
            path = self._d().generate_report(fmt_map[ch])
            if path:
                print(f"  {Fore.GREEN}✓ {t('report_saved')}: {path}{Style.RESET_ALL}")

    def _full_scan(self):
        print_header("FULL SYSTEM SCAN")
        print(f"  {Fore.CYAN}{t('full_scan_running')}{Style.RESET_ALL}\n")
        from .utils import save_scan
        results = {}
        results["process"]  = self._p().run_full_scan()
        results["network"]  = self._n().run_full_scan()
        results["security"] = self._s().run_full_scan()
        results["malware"]  = self._m().run_full_scan()
        results["log"]      = self._l().run_full_scan()
        results["file"]     = self._f().run_full_scan()

        total = sum(
            len(v.get("suspicious", [])) + len(v.get("threats", [])) +
            len(v.get("findings", [])) + len(v.get("suspicious_files", []))
            for v in results.values()
        )
        levels = [v.get("threat_level","SAFE") for v in results.values()]
        level  = "CRITICAL" if "CRITICAL" in levels else ("WARNING" if "WARNING" in levels else "SAFE")
        icon   = "🔴" if level == "CRITICAL" else ("🟡" if level == "WARNING" else "🟢")

        print_section(t("full_scan_summary"))
        print(f"  {icon}  {t('threat_level')}: {level}")
        print(f"  {t('total_findings')}: {total}")
        save_scan("FULL_SCAN", total, level, f"Full scan: {total} findings")

    def _live_monitor(self):
        interval = CONFIG.get("monitoring", {}).get("refresh_interval", 5)
        print(f"  {Fore.CYAN}{t('live_monitor_start').format(interval)}{Style.RESET_ALL}\n")
        try:
            while True:
                _clear()
                self._d().display_live()
                time.sleep(interval)
        except KeyboardInterrupt:
            print(f"\n  {Fore.YELLOW}{t('stopped')}{Style.RESET_ALL}")

    def _launch_web(self):
        try:
            from .web_dashboard import create_app
            web_cfg = CONFIG.get("web_dashboard", {})
            host = web_cfg.get("host", "0.0.0.0")
            port = int(os.environ.get("PORT", web_cfg.get("port", 5000)))
            app  = create_app()
            thread = threading.Thread(
                target=lambda: app.run(host=host, port=port, debug=False),
                daemon=True
            )
            thread.start()
            print(f"\n  {Fore.GREEN}✓ {t('web_running')} http://{host}:{port}{Style.RESET_ALL}")
            print(f"  {t('web_return')}")
        except Exception as e:
            print(f"  {Fore.RED}{t('web_failed')}: {e}{Style.RESET_ALL}")

    def _change_language(self):
        lang_select_prompt()
        _clear()
        print(Fore.CYAN + BANNER + Style.RESET_ALL)

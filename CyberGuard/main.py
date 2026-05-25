#!/usr/bin/env python3
"""
DroolGD – Cybersecurity Analysis Platform  v1.0
Main entry point: language selection, CLI argument parsing, module dispatch.

Usage:
    python main.py --help
    python main.py --interactive            (full interactive menu, language select on first run)
    python main.py --lang tr --interactive  (force Turkish)
    python main.py --scan
    python main.py --web
    python main.py --port-scan-adv 192.168.1.1
    python main.py --web-scan http://target.com
    python main.py --ssl-check google.com
    python main.py --net-recon dns google.com
    python main.py --cve-search log4j
"""

import os
import sys
import argparse
import platform

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.utils import (
    CONFIG, logger, init_database, require_privileges,
    print_header, print_section, colored, now_str, IS_WINDOWS
)
from modules.i18n import t, lang_select_prompt, load_lang_from_config, set_lang
from colorama import Fore, Style, init

init(autoreset=True)

BANNER = f"""
{Fore.CYAN}
   ____                   _  ____ ____
  |  _ \\ _ __ ___   ___  | |/ ___|  _ \\
  | | | | '__/ _ \\ / _ \\ | | |  _| | | |
  | |_| | | | (_) | (_) || | |_| | |_| |
  |____/|_|  \\___/ \\___(_)_|\\____|____/
{Style.RESET_ALL}
  {Fore.WHITE}DroolGD  {Fore.YELLOW}v1.0{Style.RESET_ALL}  {Fore.WHITE}|  Cybersecurity Analysis Platform{Style.RESET_ALL}
  {Fore.CYAN}Platform: {platform.system()} {platform.release()} | Python {sys.version.split()[0]}{Style.RESET_ALL}
  {"─" * 55}
"""


# ── Argument Parser ────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="DroolGD",
        description="DroolGD v1.0 – Cybersecurity Analysis Platform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --interactive              Full interactive menu (language prompt)
  python main.py --lang tr --interactive    Force Turkish language
  python main.py --scan                     Full system scan
  python main.py --threat-level             Current threat level
  python main.py --network-check            Network connections & port scan
  python main.py --malware-check            Malware scan
  python main.py --security-check           System security check
  python main.py --log-analysis             Log analysis
  python main.py --hash-string "hello"      Hash a string
  python main.py --password-check "P@ss"    Password strength
  python main.py --port-scan-adv 127.0.0.1  Advanced port scan
  python main.py --web-scan http://target   Web vulnerability scan
  python main.py --ssl-check google.com     SSL/TLS certificate check
  python main.py --net-recon dns google.com DNS recon
  python main.py --cve-search log4j         CVE search
  python main.py --generate-report html     HTML report
  python main.py --web                      Flask web dashboard
        """
    )

    # Language
    lang_group = parser.add_argument_group("Language / Dil")
    lang_group.add_argument("--lang", choices=["en", "tr"], default=None,
                             help="Set language: en (English) or tr (Türkçe)")
    lang_group.add_argument("--no-lang-prompt", action="store_true",
                             help="Skip language selection prompt")

    # Scan & Analysis
    scan_group = parser.add_argument_group("Scan & Analysis")
    scan_group.add_argument("--scan",             action="store_true", help="Full system scan")
    scan_group.add_argument("--process-analyze",  metavar="NAME_OR_PID")
    scan_group.add_argument("--network-check",    action="store_true")
    scan_group.add_argument("--malware-check",    action="store_true")
    scan_group.add_argument("--log-analysis",     action="store_true")
    scan_group.add_argument("--security-check",   action="store_true")
    scan_group.add_argument("--file-scan",        metavar="DIRECTORY")
    scan_group.add_argument("--port-scan",        action="store_true", help="Quick localhost port scan")
    scan_group.add_argument("--port-scan-range",  metavar="START:END")
    scan_group.add_argument("--traffic-analysis", action="store_true")

    # New Tools
    new_group = parser.add_argument_group("Extra Security Tools")
    new_group.add_argument("--port-scan-adv",  metavar="HOST",
                            help="Advanced port scanner (top 100 ports)")
    new_group.add_argument("--port-scan-full", metavar="HOST",
                            help="Full port scan 1-65535 (slow!)")
    new_group.add_argument("--banner-grab",    metavar="HOST",
                            help="Service/banner grabbing on common ports")
    new_group.add_argument("--web-scan",       metavar="URL",
                            help="Web vulnerability scan (headers/SQLi/XSS/dirs)")
    new_group.add_argument("--web-headers",    metavar="URL",
                            help="HTTP security headers check")
    new_group.add_argument("--web-sqli",       metavar="URL",
                            help="SQL injection probe")
    new_group.add_argument("--web-xss",        metavar="URL",
                            help="XSS probe")
    new_group.add_argument("--web-dirs",       metavar="URL",
                            help="Directory brute force")
    new_group.add_argument("--ssl-check",      metavar="HOST",
                            help="SSL/TLS certificate check")
    new_group.add_argument("--ssl-port",       type=int, default=443,
                            help="Port for --ssl-check (default 443)")
    new_group.add_argument("--net-recon",      nargs=2, metavar=("TYPE", "TARGET"),
                            help="Network recon: TYPE=arp|dns|whois|subdomain|trace")
    new_group.add_argument("--arp-scan",       metavar="NETWORK", nargs="?", const="auto",
                            help="ARP scan local network (e.g. 192.168.1.0/24)")
    new_group.add_argument("--cve-search",     metavar="QUERY",
                            help="Search CVE database")
    new_group.add_argument("--cve-lookup",     metavar="CVE_ID",
                            help="Lookup specific CVE ID (e.g. CVE-2021-44228)")
    new_group.add_argument("--cve-packages",   action="store_true",
                            help="Check installed packages for known CVEs")

    # Monitoring
    mon_group = parser.add_argument_group("Monitoring")
    mon_group.add_argument("--monitor",      action="store_true")
    mon_group.add_argument("--threat-level", action="store_true")
    mon_group.add_argument("--dashboard",    action="store_true")

    # Cryptography
    crypto_group = parser.add_argument_group("Cryptography & Hashing")
    crypto_group.add_argument("--hash-file",       metavar="PATH")
    crypto_group.add_argument("--hash-string",     metavar="TEXT")
    crypto_group.add_argument("--password-check",  metavar="PASSWORD")
    crypto_group.add_argument("--crack-hash",      metavar="HASH")
    crypto_group.add_argument("--hash-algorithm",  default="md5")
    crypto_group.add_argument("--wordlist",        metavar="PATH")
    crypto_group.add_argument("--encrypted-scan",  metavar="DIRECTORY")
    crypto_group.add_argument("--compare-hash",    nargs=2, metavar=("FILE", "HASH"))

    # Reporting
    report_group = parser.add_argument_group("Reporting")
    report_group.add_argument("--generate-report", metavar="FORMAT",
                               help="html / pdf / excel / json")

    # Anomaly Detection
    ml_group = parser.add_argument_group("Anomaly Detection")
    ml_group.add_argument("--collect-baseline", metavar="SECONDS", type=int)
    ml_group.add_argument("--train-model",      action="store_true")
    ml_group.add_argument("--anomaly-score",    action="store_true")
    ml_group.add_argument("--anomaly-monitor",  metavar="SECONDS", type=int)

    # Miscellaneous
    misc_group = parser.add_argument_group("Miscellaneous")
    misc_group.add_argument("--startup-programs", action="store_true")
    misc_group.add_argument("--scan-history",      action="store_true")
    misc_group.add_argument("--alert-history",     action="store_true")
    misc_group.add_argument("--virustotal",        metavar="FILE_OR_HASH")
    misc_group.add_argument("--kill-pid",          metavar="PID", type=int)
    misc_group.add_argument("--process-tree",      metavar="PID", type=int,
                             nargs="?", const=0)
    misc_group.add_argument("--export-logs",       metavar="PATH")

    # Interface
    iface_group = parser.add_argument_group("Interface")
    iface_group.add_argument("--interactive", action="store_true",
                              help="Launch interactive CLI menu")
    iface_group.add_argument("--web",         action="store_true",
                              help="Launch Flask web dashboard")
    iface_group.add_argument("--web-port",    type=int, default=None)

    return parser


# ── Command Dispatch ──────────────────────────────────────────────────────────

def run(args: argparse.Namespace) -> None:

    # ── Full Scan ─────────────────────────────────────────────────────────
    if args.scan:
        from modules.process_monitor  import ProcessMonitor
        from modules.network_monitor  import NetworkMonitor
        from modules.file_monitor     import FileMonitor
        from modules.system_security  import SystemSecurity
        from modules.malware_detector import MalwareDetector
        from modules.log_analyzer     import LogAnalyzer
        from modules.utils            import save_scan

        print_header("FULL SYSTEM SCAN")
        results = {}
        results["process"]  = ProcessMonitor().run_full_scan()
        results["network"]  = NetworkMonitor().run_full_scan()
        results["security"] = SystemSecurity().run_full_scan()
        results["malware"]  = MalwareDetector().run_full_scan()
        results["log"]      = LogAnalyzer().run_full_scan()
        results["file"]     = FileMonitor().run_full_scan()

        total = sum(
            len(v.get("suspicious",[]))+len(v.get("threats",[]))+
            len(v.get("findings",[]))+len(v.get("suspicious_files",[]))
            for v in results.values()
        )
        levels = [v.get("threat_level","SAFE") for v in results.values()]
        level  = "CRITICAL" if "CRITICAL" in levels else ("WARNING" if "WARNING" in levels else "SAFE")
        icon   = "🔴" if level=="CRITICAL" else ("🟡" if level=="WARNING" else "🟢")
        print_section(t("full_scan_summary"))
        print(f"  {icon}  {t('threat_level')}: {level}")
        print(f"  {t('total_findings')}: {total}")
        save_scan("FULL_SCAN", total, level, f"Full scan: {total} findings")

    # ── Advanced Port Scan ────────────────────────────────────────────────
    elif args.port_scan_adv:
        from modules.advanced_scanner import AdvancedScanner, TOP_100_PORTS
        sc = AdvancedScanner()
        sc.display_scan(args.port_scan_adv, list(set(TOP_100_PORTS)))

    elif args.port_scan_full:
        from modules.advanced_scanner import AdvancedScanner
        sc = AdvancedScanner(timeout=0.5, max_workers=300)
        print(f"  {Fore.YELLOW}Full scan (1-65535) on {args.port_scan_full} — this may take a while…{Style.RESET_ALL}")
        sc.display_scan(args.port_scan_full, list(range(1, 65536)))

    elif args.banner_grab:
        from modules.advanced_scanner import AdvancedScanner, TOP_100_PORTS
        sc = AdvancedScanner()
        sc.display_scan(args.banner_grab, list(set(TOP_100_PORTS)), grab_banners=True)

    # ── Web Scan ─────────────────────────────────────────────────────────
    elif args.web_scan:
        from modules.web_scanner import WebScanner
        ws = WebScanner()
        ws.display_headers(args.web_scan)
        ws.display_sqli(args.web_scan)
        ws.display_xss(args.web_scan)
        ws.display_dirbrute(args.web_scan)

    elif args.web_headers:
        from modules.web_scanner import WebScanner
        WebScanner().display_headers(args.web_headers)

    elif args.web_sqli:
        from modules.web_scanner import WebScanner
        WebScanner().display_sqli(args.web_sqli)

    elif args.web_xss:
        from modules.web_scanner import WebScanner
        WebScanner().display_xss(args.web_xss)

    elif args.web_dirs:
        from modules.web_scanner import WebScanner
        WebScanner().display_dirbrute(args.web_dirs)

    # ── SSL/TLS ───────────────────────────────────────────────────────────
    elif args.ssl_check:
        from modules.ssl_checker import SSLChecker
        SSLChecker().display_cert(args.ssl_check, args.ssl_port)

    # ── Network Recon ─────────────────────────────────────────────────────
    elif args.net_recon:
        recon_type, target = args.net_recon
        from modules.net_recon import NetRecon
        r = NetRecon()
        rtype = recon_type.lower()
        if   rtype == "dns":       r.display_dns(target)
        elif rtype == "whois":     r.display_whois(target)
        elif rtype == "subdomain": r.display_subdomains(target)
        elif rtype == "trace":     r.display_traceroute(target)
        elif rtype == "arp":       r.display_arp(target if target != "auto" else None)
        else:
            print(f"  {Fore.RED}Unknown recon type '{recon_type}'. Use: arp|dns|whois|subdomain|trace{Style.RESET_ALL}")

    elif args.arp_scan:
        from modules.net_recon import NetRecon
        NetRecon().display_arp(None if args.arp_scan == "auto" else args.arp_scan)

    # ── CVE Search ────────────────────────────────────────────────────────
    elif args.cve_search:
        from modules.cve_search import CVESearch
        CVESearch().display_search(args.cve_search)

    elif args.cve_lookup:
        from modules.cve_search import CVESearch
        CVESearch().display_lookup(args.cve_lookup)

    elif args.cve_packages:
        from modules.cve_search import CVESearch
        CVESearch().display_packages()

    # ── Process Analysis ──────────────────────────────────────────────────
    elif args.process_analyze:
        from modules.process_monitor import ProcessMonitor
        pm = ProcessMonitor()
        query = args.process_analyze
        if query.isdigit():
            pm.display_process_detail(int(query))
        else:
            results = pm.search_processes(query)
            print_header(f"PROCESS SEARCH: {query}")
            if not results:
                print(f"  {Fore.YELLOW}No processes found.{Style.RESET_ALL}")
            for p in results[:20]:
                flag, reasons = pm.is_suspicious(p)
                color = Fore.RED if flag else Fore.WHITE
                print(f"  {color}[{p['pid']}] {p['name']:<25} CPU={p.get('cpu_percent',0):.1f}%{Style.RESET_ALL}")
                for r in reasons:
                    print(f"       ⚠ {r}")

    elif args.network_check:
        from modules.network_monitor import NetworkMonitor
        nm = NetworkMonitor()
        nm.display_connections()
        nm.display_port_scan()
        nm.display_interfaces()
        nm.display_dns()

    elif args.malware_check:
        from modules.malware_detector import MalwareDetector
        MalwareDetector().run_full_scan()

    elif args.log_analysis:
        from modules.log_analyzer import LogAnalyzer
        LogAnalyzer().run_full_scan()

    elif args.security_check:
        from modules.system_security import SystemSecurity
        SystemSecurity().run_full_scan()

    elif args.file_scan:
        from modules.file_monitor import FileMonitor
        fm = FileMonitor()
        print_header(f"FILE SYSTEM SCAN: {args.file_scan}")
        suspects = fm.scan_directory(args.file_scan)
        if not suspects:
            print(f"  {Fore.GREEN}✓ No suspicious files found.{Style.RESET_ALL}")
        else:
            print(f"  {Fore.RED}⚠ {len(suspects)} suspicious file(s):{Style.RESET_ALL}")
            for f in suspects[:30]:
                print(f"    {f['path']}")
                for r in f["reasons"]:
                    print(f"       → {r}")

    elif args.port_scan:
        from modules.network_monitor import NetworkMonitor
        NetworkMonitor().display_port_scan()

    elif args.port_scan_range:
        from modules.network_monitor import NetworkMonitor
        try:
            start, end = map(int, args.port_scan_range.split(":"))
        except ValueError:
            print(f"  {Fore.RED}Use START:END format (e.g. 1:1024){Style.RESET_ALL}")
            sys.exit(1)
        nm = NetworkMonitor()
        print_header(f"PORT SCAN: 127.0.0.1 [{start}-{end}]")
        ports = nm.scan_ports("127.0.0.1", (start, end))
        if not ports:
            print(f"  {Fore.GREEN}No open ports.{Style.RESET_ALL}")
        else:
            from tabulate import tabulate
            rows = [[p["port"], p["service"],
                     f"{Fore.RED}DANGEROUS{Style.RESET_ALL}" if p["dangerous"]
                     else (f"{Fore.YELLOW}SUSPICIOUS{Style.RESET_ALL}" if p["suspicious"] else "OK")]
                    for p in ports]
            print(tabulate(rows, headers=["Port","Service","Flag"], tablefmt="fancy_grid"))

    elif args.traffic_analysis:
        from modules.network_analyzer import NetworkAnalyzer
        NetworkAnalyzer().run_full_scan()

    elif args.monitor:
        import time
        from modules.dashboard import Dashboard
        d = Dashboard()
        interval = CONFIG.get("monitoring", {}).get("refresh_interval", 5)
        print(f"  {Fore.CYAN}{t('live_monitor_start').format(interval)}{Style.RESET_ALL}")
        try:
            while True:
                os.system("cls" if IS_WINDOWS else "clear")
                d.display_live()
                time.sleep(interval)
        except KeyboardInterrupt:
            print(f"\n  {Fore.YELLOW}{t('stopped')}{Style.RESET_ALL}")

    elif args.dashboard or args.threat_level:
        from modules.dashboard import Dashboard, get_system_metrics, compute_threat_level
        if args.threat_level:
            m = get_system_metrics()
            level, icon = compute_threat_level(m)
            color = {"CRITICAL": Fore.RED + Style.BRIGHT, "WARNING": Fore.YELLOW, "SAFE": Fore.GREEN}.get(level, Fore.WHITE)
            print(f"\n  {icon}  {t('threat_level')}: {color}{level}{Style.RESET_ALL}")
            print(f"  CPU: {m['cpu']['percent']:.1f}%  MEM: {m['memory']['percent']:.1f}%  "
                  f"DISK: {m['disk']['percent']:.1f}%  PROCS: {m['system']['process_count']}")
        else:
            Dashboard().display_live()

    elif args.hash_file:
        from modules.crypto_tools import CryptoTools
        CryptoTools().display_file_hashes(args.hash_file)

    elif args.hash_string:
        from modules.crypto_tools import CryptoTools
        hashes = CryptoTools().hash_string(args.hash_string)
        print_header("STRING HASH")
        for algo, val in hashes.items():
            print(f"  {Fore.CYAN}{algo.upper():<8}{Style.RESET_ALL} {val}")

    elif args.password_check:
        from modules.crypto_tools import CryptoTools
        CryptoTools().display_password_strength(args.password_check)

    elif args.crack_hash:
        from modules.crypto_tools import CryptoTools
        ct = CryptoTools()
        print_header(f"HASH CRACK ({args.hash_algorithm.upper()})")
        result = (ct.crack_hash_from_file(args.crack_hash, args.wordlist, args.hash_algorithm)
                  if args.wordlist else ct.crack_hash_simulation(args.crack_hash, args.hash_algorithm))
        if result.get("cracked"):
            print(f"  {Fore.RED}⚠ CRACKED: {result['password']}{Style.RESET_ALL}")
        else:
            print(f"  {Fore.GREEN}Not found ({result['attempts']} attempts).{Style.RESET_ALL}")

    elif args.encrypted_scan:
        from modules.crypto_tools import CryptoTools
        CryptoTools().display_encrypted_scan(args.encrypted_scan)

    elif args.compare_hash:
        from modules.crypto_tools import CryptoTools
        file_path, expected = args.compare_hash
        result = CryptoTools().compare_hash(file_path, expected)
        status = (f"{Fore.GREEN}✓ MATCH{Style.RESET_ALL}" if result["match"]
                  else f"{Fore.RED}✗ MISMATCH{Style.RESET_ALL}")
        print(f"\n  {status}  File: {result['file']}")

    elif args.collect_baseline is not None:
        from modules.anomaly_detector import AnomalyDetector
        samples = AnomalyDetector().collect_baseline(duration_seconds=args.collect_baseline)
        print(f"  {Fore.GREEN}✓ Collected {len(samples)} samples. Run --train-model next.{Style.RESET_ALL}")

    elif args.train_model:
        from modules.anomaly_detector import AnomalyDetector
        AnomalyDetector().train()

    elif args.anomaly_score:
        from modules.anomaly_detector import AnomalyDetector
        AnomalyDetector().display_current_score()

    elif args.anomaly_monitor is not None:
        from modules.anomaly_detector import AnomalyDetector
        AnomalyDetector().run_continuous_monitoring(args.anomaly_monitor, 10)

    elif args.startup_programs:
        from modules.malware_detector import MalwareDetector
        MalwareDetector().display_startup_programs()

    elif args.scan_history:
        from modules.log_analyzer import LogAnalyzer
        LogAnalyzer().display_scan_history()

    elif args.alert_history:
        from modules.log_analyzer import LogAnalyzer
        LogAnalyzer().display_alert_history()

    elif args.virustotal:
        from modules.malware_detector import MalwareDetector
        md = MalwareDetector()
        target = args.virustotal
        if os.path.isfile(target):
            md.display_hash_analysis(target)
        else:
            result = md._virustotal_lookup(target)
            print_header("VIRUSTOTAL LOOKUP")
            print(f"  {result}" if result else f"  {Fore.YELLOW}VirusTotal disabled or failed.{Style.RESET_ALL}")

    elif args.kill_pid:
        from modules.process_monitor import ProcessMonitor
        ok = ProcessMonitor().kill_process(args.kill_pid)
        print(f"  {t('success') if ok else t('failed')} — PID {args.kill_pid}")

    elif args.process_tree is not None:
        from modules.process_monitor import ProcessMonitor
        pm  = ProcessMonitor()
        pid = args.process_tree if args.process_tree != 0 else None
        pm.print_process_tree(pm.get_process_tree(pid))

    elif args.export_logs:
        from modules.log_analyzer import LogAnalyzer
        path = LogAnalyzer().export_summary(args.export_logs)
        print(f"  {Fore.GREEN}✓ Exported: {path}{Style.RESET_ALL}")

    elif args.generate_report:
        from modules.dashboard import Dashboard
        Dashboard().generate_report(args.generate_report)

    elif args.web:
        from modules.web_dashboard import create_app
        web_cfg = CONFIG.get("web_dashboard", {})
        port = args.web_port or int(os.environ.get("PORT", web_cfg.get("port", 5000)))
        host = web_cfg.get("host", "0.0.0.0")
        app  = create_app()
        print(f"  {Fore.GREEN}✓ DroolGD Web Dashboard starting at http://{host}:{port}{Style.RESET_ALL}")
        print(f"  Press Ctrl+C to stop.")
        app.run(host=host, port=port, debug=False)

    elif args.interactive:
        from modules.ui_interface import InteractiveUI
        InteractiveUI().run()

    else:
        print(BANNER)
        print(f"  {Fore.CYAN}Run with --help to see all options, or --interactive for the menu.{Style.RESET_ALL}\n")


# ── Entry Point ────────────────────────────────────────────────────────────────

def main():
    init_database()
    parser = build_parser()
    args   = parser.parse_args()

    # ── Language resolution order:
    #    1. --lang flag  →  override
    #    2. config.json  →  saved preference
    #    3. prompt user  →  only for interactive / no-arg runs
    if args.lang:
        set_lang(args.lang)
    else:
        saved = load_lang_from_config()
        if not saved or saved not in ("en", "tr"):
            # Only prompt if interactive or no arguments given
            is_interactive = args.interactive or len(sys.argv) == 1
            if is_interactive and not args.no_lang_prompt:
                print(BANNER)
                lang_select_prompt()

    print(BANNER)

    no_args = not any([
        args.scan, args.interactive, args.web, args.monitor, args.dashboard,
        args.threat_level, args.process_analyze, args.network_check,
        args.malware_check, args.log_analysis, args.security_check,
        args.file_scan, args.port_scan, args.port_scan_range,
        args.traffic_analysis, args.hash_file, args.hash_string,
        args.password_check, args.crack_hash, args.encrypted_scan,
        args.compare_hash, args.collect_baseline is not None, args.train_model,
        args.anomaly_score, args.anomaly_monitor is not None,
        args.startup_programs, args.scan_history, args.alert_history,
        args.virustotal, args.kill_pid, args.process_tree is not None,
        args.export_logs, args.generate_report,
        # New tools
        args.port_scan_adv, args.port_scan_full, args.banner_grab,
        args.web_scan, args.web_headers, args.web_sqli, args.web_xss, args.web_dirs,
        args.ssl_check, args.net_recon, args.arp_scan,
        args.cve_search, args.cve_lookup, args.cve_packages,
    ])

    if no_args:
        # Launch interactive by default
        from modules.ui_interface import InteractiveUI
        InteractiveUI().run()
    else:
        run(args)


if __name__ == "__main__":
    main()

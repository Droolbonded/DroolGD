"""
DroolGD – Internationalization (i18n) Module
Supports English and Turkish. Language is saved to config.json.
"""
import os
import json
from .utils import CONFIG, BASE_DIR

STRINGS: dict[str, dict[str, str]] = {
    "en": {
        # ── Startup ───────────────────────────────────────────────────────
        "welcome":        "Welcome to DroolGD",
        "goodbye":        "Goodbye. Stay secure!",
        "press_enter":    "Press Enter to continue...",
        "select_option":  "Select option: ",
        "invalid_option": "Invalid option.",
        "back":           "Back to Main Menu",
        "yes":            "yes",
        "no":             "no",
        "choice":         "Choice",
        "target":         "Target",
        "scanning":       "Scanning...",
        "done":           "Done",
        "found":          "Found",
        "not_found":      "Not found",
        "error":          "Error",
        "success":        "Success",
        "failed":         "Failed",
        "port":           "Port",
        "service":        "Service",
        "status":         "Status",
        "open":           "OPEN",
        "closed":         "closed",
        "host":           "Host",
        "result":         "Result",
        "results":        "results",
        "no_results":     "No results found.",
        "running":        "Running",
        "stopped":        "Stopped",
        "live_stop":      "Press Ctrl+C to stop",

        # ── Main Menu ─────────────────────────────────────────────────────
        "menu_title": "MAIN MENU",
        "menu_1":  " System Health Dashboard",
        "menu_2":  " Full System Scan",
        "menu_3":  " Process Monitor",
        "menu_4":  " Network Monitor",
        "menu_5":  " File System Monitor",
        "menu_6":  " System Security Check",
        "menu_7":  " Malware & Threat Detection",
        "menu_8":  " Network Traffic Analysis",
        "menu_9":  " Log Analysis",
        "menu_10": " Cryptography Tools",
        "menu_11": " Anomaly Detection (ML)",
        "menu_12": " Generate Report",
        "menu_13": " Alert History",
        "menu_14": " Live Monitoring Mode",
        "menu_15": " Launch Web Dashboard",
        "menu_16": " Advanced Port Scanner",
        "menu_17": " Web Vulnerability Scanner",
        "menu_18": " Network Reconnaissance",
        "menu_19": " SSL/TLS Certificate Checker",
        "menu_20": " CVE / Exploit Search",
        "menu_21": " Change Language / Dil Değiştir",
        "menu_0":  " Exit",

        # ── Process Menu ──────────────────────────────────────────────────
        "proc_menu_title": "PROCESS MONITOR",
        "proc_1": "List top processes (CPU)",
        "proc_2": "List top processes (MEM)",
        "proc_3": "Detect suspicious processes",
        "proc_4": "Process tree",
        "proc_5": "Search process",
        "proc_6": "Kill process",
        "proc_7": "Process detail",
        "proc_root_pid": "Root PID (blank = system): ",
        "proc_search":   "Search query: ",
        "proc_found":    "process(es) found",
        "proc_pid_kill": "PID to kill: ",
        "proc_force":    "Force kill? (y/N): ",
        "proc_pid_detail": "PID: ",

        # ── Crypto Menu ───────────────────────────────────────────────────
        "crypto_menu_title": "CRYPTOGRAPHY TOOLS",
        "crypto_1": "Hash a File (MD5/SHA1/SHA256/SHA512)",
        "crypto_2": "Hash a String",
        "crypto_3": "Password Strength Check",
        "crypto_4": "Crack Hash (dictionary simulation)",
        "crypto_5": "Scan for Encrypted Files",
        "crypto_6": "Back to Main Menu",
        "crypto_file_path":  "File path: ",
        "crypto_text":       "Text to hash: ",
        "crypto_password":   "Password (hidden input): ",
        "crypto_hash_input": "Hash to crack: ",
        "crypto_algorithm":  "Algorithm (md5/sha1/sha256) [md5]: ",
        "crypto_cracked":    "CRACKED",
        "crypto_not_cracked":"Not found in common password list.",
        "crypto_attempts":   "Attempts",
        "crypto_directory":  "Directory to scan [/tmp]: ",

        # ── Anomaly Menu ──────────────────────────────────────────────────
        "anomaly_menu_title": "ANOMALY DETECTION",
        "anomaly_1": "Check current system score",
        "anomaly_2": "Collect baseline (60 seconds)",
        "anomaly_3": "Train model",
        "anomaly_4": "Live anomaly monitoring (5 min)",
        "anomaly_5": "Model status",
        "anomaly_duration": "Duration in seconds [60]: ",

        # ── Report Menu ───────────────────────────────────────────────────
        "report_menu_title": "GENERATE REPORT",
        "report_1": "HTML Report",
        "report_2": "PDF Report",
        "report_3": "Excel Report",
        "report_4": "JSON Report",
        "report_5": "Back to Main Menu",
        "report_saved": "Report saved",

        # ── Advanced Port Scanner ─────────────────────────────────────────
        "portscan_title":     "ADVANCED PORT SCANNER",
        "portscan_target":    "Target host [127.0.0.1]: ",
        "portscan_mode":      "Scan mode:",
        "portscan_mode_1":    "TCP – Top 100 common ports",
        "portscan_mode_2":    "TCP – Custom range",
        "portscan_mode_3":    "TCP – Full scan (1-65535, slow)",
        "portscan_mode_4":    "Service & banner grab",
        "portscan_range":     "Port range START-END [1-1024]: ",
        "portscan_scanning":  "Scanning ports on",
        "portscan_open":      "open ports found",
        "portscan_no_open":   "No open ports found.",
        "portscan_banner":    "Banner",
        "portscan_dangerous": "DANGEROUS",
        "portscan_suspicious":"SUSPICIOUS",

        # ── Web Scanner ───────────────────────────────────────────────────
        "webscan_title":   "WEB VULNERABILITY SCANNER",
        "webscan_url":     "Target URL (e.g. http://example.com): ",
        "webscan_mode":    "Scan type:",
        "webscan_mode_1":  "HTTP Headers Security",
        "webscan_mode_2":  "SQL Injection Probe",
        "webscan_mode_3":  "XSS Probe",
        "webscan_mode_4":  "Directory Brute Force",
        "webscan_mode_5":  "Full Scan (all above)",
        "webscan_missing_header": "Missing security header",
        "webscan_vulnerable": "POTENTIALLY VULNERABLE",
        "webscan_safe":    "Seems safe",
        "webscan_found_dir": "Directory found",

        # ── Net Recon ─────────────────────────────────────────────────────
        "recon_title":   "NETWORK RECONNAISSANCE",
        "recon_mode":    "Recon type:",
        "recon_mode_1":  "ARP Scan (local network hosts)",
        "recon_mode_2":  "DNS Lookup",
        "recon_mode_3":  "WHOIS Lookup",
        "recon_mode_4":  "Subdomain Enumeration",
        "recon_mode_5":  "Traceroute",
        "recon_target":  "Target (IP/domain): ",
        "recon_network": "Network (e.g. 192.168.1.0/24) [auto]: ",
        "recon_hosts":   "hosts found",
        "recon_hops":    "hops",

        # ── SSL Checker ───────────────────────────────────────────────────
        "ssl_title":     "SSL/TLS CERTIFICATE CHECKER",
        "ssl_host":      "Host (e.g. google.com): ",
        "ssl_port":      "Port [443]: ",
        "ssl_valid":     "Certificate VALID",
        "ssl_expired":   "Certificate EXPIRED",
        "ssl_expiry":    "Expires",
        "ssl_issuer":    "Issuer",
        "ssl_subject":   "Subject",
        "ssl_grade":     "Grade",
        "ssl_weak":      "Weak cipher detected",
        "ssl_ok":        "No critical issues found",

        # ── CVE Search ────────────────────────────────────────────────────
        "cve_title":     "CVE / EXPLOIT SEARCH",
        "cve_query":     "Search (software name / CVE ID): ",
        "cve_mode":      "Search mode:",
        "cve_mode_1":    "Search local CVE database",
        "cve_mode_2":    "Search by installed packages",
        "cve_mode_3":    "Lookup CVE ID",
        "cve_id":        "CVE ID (e.g. CVE-2021-44228): ",
        "cve_severity":  "Severity",
        "cve_score":     "CVSS Score",
        "cve_found":     "CVE entries found",
        "cve_none":      "No CVEs found for that query.",

        # ── Misc ──────────────────────────────────────────────────────────
        "live_monitor_start": "Live monitoring (every {}s) — press Ctrl+C to stop",
        "web_running":   "Web dashboard running at",
        "web_return":    "Press Enter to return to CLI (web server keeps running).",
        "web_failed":    "Failed to start web dashboard",
        "full_scan_running": "Running all modules...",
        "full_scan_summary": "FULL SCAN SUMMARY",
        "threat_level":  "Overall Threat Level",
        "total_findings":"Total findings",
    },

    # ─────────────────────────────────────────────────────────────────────────
    "tr": {
        # ── Başlangıç ─────────────────────────────────────────────────────
        "welcome":        "DroolGD'ye Hoş Geldiniz",
        "goodbye":        "Güle güle. Güvende kalın!",
        "press_enter":    "Devam etmek için Enter'a basın...",
        "select_option":  "Seçenek: ",
        "invalid_option": "Geçersiz seçenek.",
        "back":           "Ana Menüye Dön",
        "yes":            "evet",
        "no":             "hayır",
        "choice":         "Seçim",
        "target":         "Hedef",
        "scanning":       "Taranıyor...",
        "done":           "Tamamlandı",
        "found":          "Bulundu",
        "not_found":      "Bulunamadı",
        "error":          "Hata",
        "success":        "Başarılı",
        "failed":         "Başarısız",
        "port":           "Port",
        "service":        "Servis",
        "status":         "Durum",
        "open":           "AÇIK",
        "closed":         "kapalı",
        "host":           "Host",
        "result":         "Sonuç",
        "results":        "sonuç",
        "no_results":     "Sonuç bulunamadı.",
        "running":        "Çalışıyor",
        "stopped":        "Durduruldu",
        "live_stop":      "Durdurmak için Ctrl+C'ye basın",

        # ── Ana Menü ──────────────────────────────────────────────────────
        "menu_title": "ANA MENÜ",
        "menu_1":  " Sistem Sağlık Paneli",
        "menu_2":  " Tam Sistem Taraması",
        "menu_3":  " Süreç İzleyici",
        "menu_4":  " Ağ İzleyici",
        "menu_5":  " Dosya Sistemi İzleyici",
        "menu_6":  " Sistem Güvenlik Kontrolü",
        "menu_7":  " Zararlı Yazılım & Tehdit Tespiti",
        "menu_8":  " Ağ Trafiği Analizi",
        "menu_9":  " Log Analizi",
        "menu_10": " Kriptografi Araçları",
        "menu_11": " Anomali Tespiti (ML)",
        "menu_12": " Rapor Oluştur",
        "menu_13": " Uyarı Geçmişi",
        "menu_14": " Canlı İzleme Modu",
        "menu_15": " Web Panelini Başlat",
        "menu_16": " Gelişmiş Port Tarayıcı",
        "menu_17": " Web Güvenlik Tarayıcısı",
        "menu_18": " Ağ Keşfi (Recon)",
        "menu_19": " SSL/TLS Sertifika Kontrolü",
        "menu_20": " CVE / Exploit Arama",
        "menu_21": " Change Language / Dil Değiştir",
        "menu_0":  " Çıkış",

        # ── Süreç Menüsü ──────────────────────────────────────────────────
        "proc_menu_title": "SÜREÇ İZLEYİCİ",
        "proc_1": "CPU'ya göre top süreçler",
        "proc_2": "RAM'e göre top süreçler",
        "proc_3": "Şüpheli süreç tespiti",
        "proc_4": "Süreç ağacı",
        "proc_5": "Süreç ara",
        "proc_6": "Süreç sonlandır",
        "proc_7": "Süreç detayı",
        "proc_root_pid": "Kök PID (boş = sistem): ",
        "proc_search":   "Arama sorgusu: ",
        "proc_found":    "süreç bulundu",
        "proc_pid_kill": "Sonlandırılacak PID: ",
        "proc_force":    "Zorla sonlandır? (e/H): ",
        "proc_pid_detail": "PID: ",

        # ── Kriptografi Menüsü ────────────────────────────────────────────
        "crypto_menu_title": "KRİPTOGRAFİ ARAÇLARI",
        "crypto_1": "Dosya Hash'le (MD5/SHA1/SHA256/SHA512)",
        "crypto_2": "Metin Hash'le",
        "crypto_3": "Parola Güç Kontrolü",
        "crypto_4": "Hash Kır (sözlük simülasyonu)",
        "crypto_5": "Şifreli Dosya Tara",
        "crypto_6": "Ana Menüye Dön",
        "crypto_file_path":  "Dosya yolu: ",
        "crypto_text":       "Hash'lenecek metin: ",
        "crypto_password":   "Parola (gizli giriş): ",
        "crypto_hash_input": "Kırılacak hash: ",
        "crypto_algorithm":  "Algoritma (md5/sha1/sha256) [md5]: ",
        "crypto_cracked":    "KIRILDI",
        "crypto_not_cracked":"Yaygın parola listesinde bulunamadı.",
        "crypto_attempts":   "Deneme",
        "crypto_directory":  "Taranacak dizin [/tmp]: ",

        # ── Anomali Menüsü ────────────────────────────────────────────────
        "anomaly_menu_title": "ANOMALİ TESPİTİ",
        "anomaly_1": "Anlık sistem skoru",
        "anomaly_2": "Temel çizgi topla (60 saniye)",
        "anomaly_3": "Modeli eğit",
        "anomaly_4": "Canlı anomali izleme (5 dk)",
        "anomaly_5": "Model durumu",
        "anomaly_duration": "Süre (saniye) [60]: ",

        # ── Rapor Menüsü ──────────────────────────────────────────────────
        "report_menu_title": "RAPOR OLUŞTUR",
        "report_1": "HTML Raporu",
        "report_2": "PDF Raporu",
        "report_3": "Excel Raporu",
        "report_4": "JSON Raporu",
        "report_5": "Ana Menüye Dön",
        "report_saved": "Rapor kaydedildi",

        # ── Gelişmiş Port Tarayıcı ────────────────────────────────────────
        "portscan_title":     "GELİŞMİŞ PORT TARAYICI",
        "portscan_target":    "Hedef host [127.0.0.1]: ",
        "portscan_mode":      "Tarama modu:",
        "portscan_mode_1":    "TCP – En yaygın 100 port",
        "portscan_mode_2":    "TCP – Özel aralık",
        "portscan_mode_3":    "TCP – Tam tarama (1-65535, yavaş)",
        "portscan_mode_4":    "Servis & banner yakalama",
        "portscan_range":     "Port aralığı BAŞLANGIÇ-BİTİŞ [1-1024]: ",
        "portscan_scanning":  "Port taranıyor",
        "portscan_open":      "açık port bulundu",
        "portscan_no_open":   "Açık port bulunamadı.",
        "portscan_banner":    "Banner",
        "portscan_dangerous": "TEHLİKELİ",
        "portscan_suspicious":"ŞÜPHELİ",

        # ── Web Tarayıcı ──────────────────────────────────────────────────
        "webscan_title":   "WEB GÜVENLİK TARAYICISI",
        "webscan_url":     "Hedef URL (ör. http://example.com): ",
        "webscan_mode":    "Tarama türü:",
        "webscan_mode_1":  "HTTP Başlık Güvenliği",
        "webscan_mode_2":  "SQL Injection Testi",
        "webscan_mode_3":  "XSS Testi",
        "webscan_mode_4":  "Dizin Brute Force",
        "webscan_mode_5":  "Tam Tarama (hepsi)",
        "webscan_missing_header": "Eksik güvenlik başlığı",
        "webscan_vulnerable": "AÇIK OLABİLİR",
        "webscan_safe":    "Güvenli görünüyor",
        "webscan_found_dir": "Dizin bulundu",

        # ── Ağ Keşfi ──────────────────────────────────────────────────────
        "recon_title":   "AĞ KEŞFİ",
        "recon_mode":    "Keşif türü:",
        "recon_mode_1":  "ARP Tarama (yerel ağ hostları)",
        "recon_mode_2":  "DNS Sorgulama",
        "recon_mode_3":  "WHOIS Sorgulama",
        "recon_mode_4":  "Subdomain Tarama",
        "recon_mode_5":  "Traceroute",
        "recon_target":  "Hedef (IP/domain): ",
        "recon_network": "Ağ (ör. 192.168.1.0/24) [otomatik]: ",
        "recon_hosts":   "host bulundu",
        "recon_hops":    "atlama",

        # ── SSL Kontrolü ──────────────────────────────────────────────────
        "ssl_title":     "SSL/TLS SERTİFİKA KONTROLÜ",
        "ssl_host":      "Host (ör. google.com): ",
        "ssl_port":      "Port [443]: ",
        "ssl_valid":     "Sertifika GEÇERLİ",
        "ssl_expired":   "Sertifika SÜRESİ DOLMUŞ",
        "ssl_expiry":    "Son kullanma",
        "ssl_issuer":    "Yayıncı",
        "ssl_subject":   "Konu",
        "ssl_grade":     "Derece",
        "ssl_weak":      "Zayıf şifreleme tespit edildi",
        "ssl_ok":        "Kritik sorun bulunamadı",

        # ── CVE Arama ─────────────────────────────────────────────────────
        "cve_title":     "CVE / EXPLOİT ARAMA",
        "cve_query":     "Arama (yazılım adı / CVE ID): ",
        "cve_mode":      "Arama modu:",
        "cve_mode_1":    "Yerel CVE veritabanında ara",
        "cve_mode_2":    "Kurulu paketleri tara",
        "cve_mode_3":    "CVE ID sorgula",
        "cve_id":        "CVE ID (ör. CVE-2021-44228): ",
        "cve_severity":  "Şiddet",
        "cve_score":     "CVSS Skoru",
        "cve_found":     "CVE kaydı bulundu",
        "cve_none":      "Bu sorgu için CVE bulunamadı.",

        # ── Genel ─────────────────────────────────────────────────────────
        "live_monitor_start": "Canlı izleme (her {}s) — durdurmak için Ctrl+C",
        "web_running":   "Web paneli çalışıyor:",
        "web_return":    "Menüye dönmek için Enter'a basın (sunucu arka planda çalışmaya devam eder).",
        "web_failed":    "Web paneli başlatılamadı",
        "full_scan_running": "Tüm modüller çalıştırılıyor...",
        "full_scan_summary": "TAM TARAMA ÖZETİ",
        "threat_level":  "Genel Tehdit Seviyesi",
        "total_findings":"Toplam bulgu",
    },
}

_current_lang: list[str] = ["en"]


def set_lang(lang: str) -> None:
    if lang in STRINGS:
        _current_lang[0] = lang


def get_lang() -> str:
    return _current_lang[0]


def t(key: str) -> str:
    """Return translated string for current language."""
    lang = _current_lang[0]
    val = STRINGS.get(lang, {}).get(key)
    if val is None:
        val = STRINGS["en"].get(key, key)
    return val


def load_lang_from_config() -> str:
    lang = CONFIG.get("language", "en")
    set_lang(lang)
    return lang


def save_lang_to_config(lang: str) -> None:
    cfg_path = os.path.join(BASE_DIR, "..", "config.json")
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        cfg["language"] = lang
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
    except Exception:
        pass


def lang_select_prompt() -> str:
    """Display language selection box and return chosen language code."""
    from colorama import Fore, Style
    print(f"\n{Fore.CYAN}  ┌──────────────────────────────────┐")
    print(f"  │   Select Language / Dil Seçin    │")
    print(f"  │                                  │")
    print(f"  │   [1]  English                   │")
    print(f"  │   [2]  Türkçe                    │")
    print(f"  └──────────────────────────────────┘{Style.RESET_ALL}")
    try:
        choice = input("  Choice / Seçim [1/2]: ").strip()
    except (KeyboardInterrupt, EOFError):
        choice = "1"
    lang = "tr" if choice == "2" else "en"
    set_lang(lang)
    save_lang_to_config(lang)
    msg = "  Language set to Turkish (Türkçe)" if lang == "tr" else "  Language set to English"
    print(f"{Fore.GREEN}{msg}{Style.RESET_ALL}\n")
    return lang

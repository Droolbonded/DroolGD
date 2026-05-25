# DroolGD v1.0 — Cybersecurity Analysis Platform

![Status](https://img.shields.io/badge/status-in%20development-orange?style=for-the-badge)
![Version](https://img.shields.io/badge/version-1.0-blue?style=for-the-badge)
![Python](https://img.shields.io/badge/python-3.11+-green?style=for-the-badge&logo=python)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-purple?style=for-the-badge)

```
   ____                   _  ____ ____
  |  _ \ _ __ ___   ___  | |/ ___|  _ \
  | | | | '__/ _ \ / _ \ | | |  _| | | |
  | |_| | | | (_) | (_) || | |_| | |_| |
  |____/|_|  \___/ \___(_)_|\____|____/

  DroolGD  v1.0  |  Cybersecurity Analysis Platform
  Bilingual: English / Türkçe
```

> ⚠️ **Bu proje v1.0 sürümüdür. Aktif geliştirme aşamasındadır. Yeni özellikler ve güncellemeler eklenmektedir.**
>
> ⚠️ **This project is under active development. New features and updates are being added.**

---

## 🚧 Geliştirme Durumu / Development Status

| Modül | Durum |
|-------|-------|
| Process Monitor | ✅ Tamamlandı |
| Network Monitor | ✅ Tamamlandı |
| File System Monitor | ✅ Tamamlandı |
| System Security | ✅ Tamamlandı |
| Malware Detector | ✅ Tamamlandı |
| Network Traffic Analyzer | ✅ Tamamlandı |
| Crypto Tools | ✅ Tamamlandı |
| Log Analyzer | ✅ Tamamlandı |
| Anomaly Detector (ML) | ✅ Tamamlandı |
| Web Dashboard | ✅ Tamamlandı |
| Advanced Port Scanner | ✅ Tamamlandı |
| Web Vulnerability Scanner | ✅ Tamamlandı |
| Network Reconnaissance | ✅ Tamamlandı |
| SSL/TLS Checker | ✅ Tamamlandı |
| CVE / Exploit Search | ✅ Tamamlandı |
| Bilingual Support (TR/EN) | ✅ Tamamlandı |
| Online CVE API Entegrasyonu | 🔄 Geliştiriliyor |
| Otomatik Güncelleme | 📋 Planlandı |
| GUI Arayüz | 📋 Planlandı |

---

## Kurulum / Installation

```bash
git clone https://github.com/Droolbonded/DroolGD.git
cd DroolGD
pip install -r requirements.txt
```

### Gereksinimler / Requirements

```bash
pip install psutil colorama flask tabulate reportlab openpyxl scikit-learn scapy requests
```

> Bazı özellikler root gerektirir / Some features require root:
> `sudo python main.py`

---

## Kullanım / Usage

### İnteraktif Menü (Önerilen / Recommended)

```bash
python main.py
```

İlk açılışta dil seçilir / Language selected on first run:
```
  ┌──────────────────────────────────┐
  │   Select Language / Dil Seçin   │
  │   [1]  English                  │
  │   [2]  Türkçe                   │
  └──────────────────────────────────┘
```

```bash
python main.py --lang tr   # Türkçe
python main.py --lang en   # English
```

### Web Dashboard

```bash
python main.py --web --web-port 8080
# → http://localhost:8080
```

### CLI Komutlar / CLI Commands

| Komut | Açıklama |
|-------|----------|
| `python main.py --scan` | Tam sistem taraması |
| `python main.py --threat-level` | Anlık tehdit seviyesi |
| `python main.py --network-check` | Ağ bağlantıları |
| `python main.py --malware-check` | Zararlı yazılım tespiti |
| `python main.py --security-check` | Sistem güvenlik kontrolü |
| `python main.py --log-analysis` | Log analizi |
| `python main.py --monitor` | Canlı izleme |

### Gelişmiş Araçlar / Extra Tools

| Komut | Açıklama |
|-------|----------|
| `python main.py --port-scan-adv 192.168.1.1` | Gelişmiş port tarayıcı |
| `python main.py --port-scan-full 192.168.1.1` | Tam 1-65535 port tarama |
| `python main.py --banner-grab 192.168.1.1` | Servis banner yakalama |
| `python main.py --web-scan http://hedef.com` | Web güvenlik taraması |
| `python main.py --ssl-check google.com` | SSL/TLS sertifika kontrolü |
| `python main.py --net-recon dns hedef.com` | DNS keşif |
| `python main.py --net-recon subdomain hedef.com` | Subdomain tarama |
| `python main.py --net-recon whois hedef.com` | WHOIS sorgulama |
| `python main.py --arp-scan` | Yerel ağ host keşfi (root) |
| `python main.py --cve-search "log4j"` | CVE veritabanı arama |
| `python main.py --cve-lookup CVE-2021-44228` | CVE ID sorgulama |
| `python main.py --cve-packages` | Kurulu paket CVE taraması |

---

## Modüller / Modules

| # | Modül | Açıklama |
|---|-------|----------|
| 1 | Process Monitor | Süreç izleme, şüpheli süreç tespiti |
| 2 | Network Monitor | Ağ bağlantıları, port tarama |
| 3 | File System Monitor | Dosya bütünlüğü kontrolü |
| 4 | System Security | Güvenlik duvarı, SSH, SUID |
| 5 | Malware Detector | İmza tabanlı zararlı yazılım tespiti |
| 6 | Network Analyzer | Bant genişliği, trafik geçmişi |
| 7 | Crypto Tools | Hash, parola güç, şifre kır |
| 8 | Log Analyzer | Başarısız giriş, komut analizi |
| 9 | Anomaly Detector | Isolation Forest ML modeli |
| 10 | Dashboard | Sistem sağlık paneli, raporlar |
| 11 | Advanced Scanner | Çok iş parçacıklı TCP port tarayıcı |
| 12 | Web Scanner | SQLi, XSS, HTTP header, dizin brute force |
| 13 | Net Recon | ARP scan, DNS, WHOIS, traceroute, subdomain |
| 14 | SSL Checker | Sertifika geçerlilik, A+ derecelendirme |
| 15 | CVE Search | 30+ CVE veritabanı, paket tarama |

---

## Yapı / Structure

```
DroolGD/
├── main.py              # Ana giriş noktası / Entry point
├── config.json          # Tüm ayarlar / Configuration
├── requirements.txt     # Python bağımlılıkları
├── README.md
└── modules/
    ├── i18n.py          # TR/EN dil sistemi
    ├── ui_interface.py  # İnteraktif CLI (21 menü)
    ├── utils.py
    ├── process_monitor.py
    ├── network_monitor.py
    ├── file_monitor.py
    ├── system_security.py
    ├── malware_detector.py
    ├── network_analyzer.py
    ├── crypto_tools.py
    ├── log_analyzer.py
    ├── anomaly_detector.py
    ├── dashboard.py
    ├── alert_system.py
    ├── web_dashboard.py
    ├── advanced_scanner.py
    ├── web_scanner.py
    ├── net_recon.py
    ├── ssl_checker.py
    └── cve_search.py
```

---

## Katkı / Contributing

Bu proje geliştirme aşamasındadır. Katkılarınızı bekliyoruz!

1. Fork'la
2. Feature branch oluştur (`git checkout -b feature/yeni-ozellik`)
3. Commit'le (`git commit -m "Yeni özellik: ..."`)
4. Push'la (`git push origin feature/yeni-ozellik`)
5. Pull Request aç

---

## ⚠️ Yasal Uyarı / Legal Notice

Bu araç **yalnızca yetkili olduğunuz sistemlerde** eğitim ve etik siber güvenlik araştırmaları için kullanılmalıdır. İzinsiz sistemlere karşı kullanımı yasaldışıdır.

*This tool should only be used on systems you are **authorized** to test. Unauthorized use is illegal.*

---

<p align="center">
  <b>DroolGD</b> — Made with ❤️ for the cybersecurity community
</p>

"""
DroolGD – Alert & Notification Module
Email alerts, desktop notifications, sound alerts, file logging,
and severity-triggered action callbacks.
"""

import os
import sys
import smtplib
import platform
import threading
import subprocess
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from colorama import Fore, Style

from .utils import (
    CONFIG, logger, print_header, print_section,
    now_str, save_alert, IS_WINDOWS, IS_LINUX, BASE_DIR
)

ALERT_CFG = CONFIG.get("alerts", {})
SEVERITY_ORDER = {"INFO": 0, "WARNING": 1, "HIGH": 2, "CRITICAL": 3}


class AlertSystem:
    """Dispatches alerts via multiple channels based on severity."""

    def __init__(self):
        self._callbacks: list = []
        self._alert_queue: list[dict] = []
        self._lock = threading.Lock()

    # ── Core Alert Dispatch ───────────────────────────────────────────────

    def trigger(self, severity: str, category: str, message: str,
                details: str = "") -> None:
        """Main entry point — dispatches alert to all enabled channels."""
        threshold = ALERT_CFG.get("severity_threshold", "WARNING")
        if SEVERITY_ORDER.get(severity.upper(), 0) < SEVERITY_ORDER.get(threshold.upper(), 0):
            return

        alert = {
            "timestamp": now_str(),
            "severity":  severity.upper(),
            "category":  category,
            "message":   message,
            "details":   details,
        }

        with self._lock:
            self._alert_queue.append(alert)

        save_alert(severity, category, message, details)
        self._print_console(alert)

        if ALERT_CFG.get("log_alerts", True):
            self._write_log_file(alert)

        if ALERT_CFG.get("email_enabled", False):
            threading.Thread(
                target=self._send_email, args=(alert,), daemon=True
            ).start()

        if ALERT_CFG.get("desktop_notify", True):
            threading.Thread(
                target=self._desktop_notification, args=(alert,), daemon=True
            ).start()

        if ALERT_CFG.get("sound_enabled", False) and severity in ("HIGH", "CRITICAL"):
            self._play_sound()

        for cb in self._callbacks:
            try:
                cb(alert)
            except Exception as e:
                logger.warning(f"Alert callback error: {e}")

    # ── Console Output ────────────────────────────────────────────────────

    def _print_console(self, alert: dict) -> None:
        sev   = alert["severity"]
        color = {
            "CRITICAL": Fore.RED + Style.BRIGHT,
            "HIGH":     Fore.RED,
            "WARNING":  Fore.YELLOW,
            "INFO":     Fore.CYAN,
        }.get(sev, Fore.WHITE)
        icon = {"CRITICAL": "🔴", "HIGH": "🟠", "WARNING": "🟡", "INFO": "🔵"}.get(sev, "•")
        print(f"\n  {icon} {color}[{sev}] [{alert['category']}] {alert['message']}{Style.RESET_ALL}")
        if alert.get("details"):
            print(f"     Details: {alert['details'][:100]}")

    # ── Log File ──────────────────────────────────────────────────────────

    def _write_log_file(self, alert: dict) -> None:
        log_dir = os.path.join(BASE_DIR, CONFIG.get("logging", {}).get("log_dir", "logs"))
        os.makedirs(log_dir, exist_ok=True)
        alert_log = os.path.join(log_dir, "alerts.log")
        try:
            with open(alert_log, "a") as f:
                f.write(
                    f"[{alert['timestamp']}] [{alert['severity']}] "
                    f"[{alert['category']}] {alert['message']}"
                    + (f" | {alert['details']}" if alert.get("details") else "")
                    + "\n"
                )
        except OSError as e:
            logger.warning(f"Could not write alert log: {e}")

    # ── Email Alert ───────────────────────────────────────────────────────

    def _send_email(self, alert: dict) -> None:
        smtp   = ALERT_CFG.get("email_smtp", "")
        port   = ALERT_CFG.get("email_port", 587)
        sender = ALERT_CFG.get("email_sender", "")
        passwd = ALERT_CFG.get("email_password", "")
        recip  = ALERT_CFG.get("email_recipient", "")

        if not all([smtp, sender, passwd, recip]):
            return

        subject = f"[DroolGD] {alert['severity']} – {alert['category']}"
        body = (
            f"DroolGD Security Alert\n"
            f"{'=' * 40}\n"
            f"Time:     {alert['timestamp']}\n"
            f"Severity: {alert['severity']}\n"
            f"Category: {alert['category']}\n"
            f"Message:  {alert['message']}\n"
            f"Details:  {alert.get('details','')}\n"
        )

        msg = MIMEMultipart()
        msg["From"]    = sender
        msg["To"]      = recip
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain"))

        try:
            with smtplib.SMTP(smtp, port, timeout=10) as server:
                server.ehlo()
                server.starttls()
                server.login(sender, passwd)
                server.sendmail(sender, recip, msg.as_string())
            logger.info(f"Alert email sent to {recip}")
        except Exception as e:
            logger.warning(f"Email alert failed: {e}")

    # ── Desktop Notification ──────────────────────────────────────────────

    def _desktop_notification(self, alert: dict) -> None:
        title   = f"DroolGD – {alert['severity']}"
        message = f"[{alert['category']}] {alert['message']}"
        try:
            if IS_WINDOWS:
                # Use msg command or plyer if available
                try:
                    from plyer import notification
                    notification.notify(title=title, message=message[:255],
                                        app_name="DroolGD", timeout=10)
                except ImportError:
                    pass
            elif IS_LINUX:
                # Try notify-send
                subprocess.Popen(
                    ["notify-send", "--urgency=critical", title, message],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
            else:
                # macOS
                subprocess.Popen(
                    ["osascript", "-e",
                     f'display notification "{message}" with title "{title}"'],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
        except Exception:
            pass  # Desktop notifications are best-effort

    # ── Sound Alert ───────────────────────────────────────────────────────

    def _play_sound(self) -> None:
        try:
            if IS_WINDOWS:
                import winsound
                winsound.MessageBeep(winsound.MB_ICONHAND)
            elif IS_LINUX:
                subprocess.Popen(["paplay", "/usr/share/sounds/freedesktop/stereo/bell.oga"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                subprocess.Popen(["afplay", "/System/Library/Sounds/Basso.aiff"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass

    # ── Callback Registration ─────────────────────────────────────────────

    def register_callback(self, fn) -> None:
        """Register a function to be called on every alert: fn(alert_dict)."""
        self._callbacks.append(fn)

    # ── Alert Queue ───────────────────────────────────────────────────────

    def get_recent_alerts(self, n: int = 50) -> list[dict]:
        with self._lock:
            return list(reversed(self._alert_queue[-n:]))

    def clear_queue(self) -> None:
        with self._lock:
            self._alert_queue.clear()

    # ── Test / Display ────────────────────────────────────────────────────

    def test_alert(self, severity: str = "WARNING") -> None:
        """Fire a test alert to verify all channels are working."""
        self.trigger(severity, "TEST",
                     f"DroolGD test alert ({severity})",
                     "This is a test — no action required.")

    def display_queue(self) -> None:
        print_header("RECENT ALERTS (in-memory queue)")
        alerts = self.get_recent_alerts()
        if not alerts:
            print(f"{Fore.GREEN}No alerts in queue.{Style.RESET_ALL}")
            return
        for a in alerts:
            sev   = a["severity"]
            color = Fore.RED if sev == "CRITICAL" else (Fore.YELLOW if sev == "WARNING" else Fore.CYAN)
            print(f"  {color}[{a['timestamp']}] [{sev}] [{a['category']}] {a['message']}{Style.RESET_ALL}")


# Module-level singleton
alert_system = AlertSystem()


def alert(severity: str, category: str, message: str, details: str = "") -> None:
    """Convenience function to fire an alert via the singleton."""
    alert_system.trigger(severity, category, message, details)

"""
DroolGD – AI & Anomaly Detection Module
Trains an Isolation Forest model on system baselines and scores
current behavior for anomalies. Provides risk probability scores.
"""

import os
import time
import datetime
import json
import joblib
import numpy as np
import psutil
from colorama import Fore, Style
from tabulate import tabulate

from .utils import (
    CONFIG, logger, print_header, print_section,
    now_str, save_scan, save_alert, get_db_connection, BASE_DIR
)

AI_CFG = CONFIG.get("anomaly_detection", {})
MODEL_PATH     = os.path.join(BASE_DIR, AI_CFG.get("model_path", "models/anomaly_model.pkl"))
CONTAMINATION  = AI_CFG.get("contamination", 0.1)
MIN_SAMPLES    = AI_CFG.get("min_samples", 50)

FEATURE_NAMES = [
    "cpu_percent",
    "mem_percent",
    "net_bytes_sent_rate",
    "net_bytes_recv_rate",
    "process_count",
    "tcp_connections",
    "disk_read_rate",
    "disk_write_rate",
]


def _collect_features(prev_net=None, prev_disk=None, elapsed: float = 1.0) -> dict:
    """Collect a single feature vector from the current system state."""
    cpu   = psutil.cpu_percent(interval=0)
    mem   = psutil.virtual_memory().percent
    procs = len(psutil.pids())

    net = psutil.net_io_counters()
    net_sent_rate = ((net.bytes_sent - (prev_net.bytes_sent if prev_net else net.bytes_sent))
                     / max(elapsed, 0.1))
    net_recv_rate = ((net.bytes_recv - (prev_net.bytes_recv if prev_net else net.bytes_recv))
                     / max(elapsed, 0.1))

    disk = psutil.disk_io_counters()
    disk_read_rate  = 0.0
    disk_write_rate = 0.0
    if disk and prev_disk:
        disk_read_rate  = (disk.read_bytes  - prev_disk.read_bytes)  / max(elapsed, 0.1)
        disk_write_rate = (disk.write_bytes - prev_disk.write_bytes) / max(elapsed, 0.1)

    try:
        tcp_count = len([c for c in psutil.net_connections(kind="tcp") if c.status == "ESTABLISHED"])
    except psutil.AccessDenied:
        tcp_count = 0

    return {
        "cpu_percent":          cpu,
        "mem_percent":          mem,
        "net_bytes_sent_rate":  net_sent_rate,
        "net_bytes_recv_rate":  net_recv_rate,
        "process_count":        procs,
        "tcp_connections":      tcp_count,
        "disk_read_rate":       disk_read_rate,
        "disk_write_rate":      disk_write_rate,
        "_net":                 net,
        "_disk":                disk,
    }


def _features_to_vector(features: dict) -> list[float]:
    return [float(features.get(f, 0.0)) for f in FEATURE_NAMES]


class AnomalyDetector:
    """Machine-learning based anomaly detection using Isolation Forest."""

    def __init__(self):
        self.model = None
        self._load_model()

    # ── Model Persistence ─────────────────────────────────────────────────

    def _load_model(self) -> None:
        """Load a pre-trained model from disk if it exists."""
        if os.path.exists(MODEL_PATH):
            try:
                self.model = joblib.load(MODEL_PATH)
                logger.info(f"Anomaly model loaded from {MODEL_PATH}")
            except Exception as e:
                logger.warning(f"Could not load anomaly model: {e}")
                self.model = None

    def _save_model(self) -> None:
        os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
        joblib.dump(self.model, MODEL_PATH)
        logger.info(f"Anomaly model saved to {MODEL_PATH}")

    # ── Baseline Collection ───────────────────────────────────────────────

    def collect_baseline(self, duration_seconds: int = 60,
                         sample_interval: int = 2) -> list[list[float]]:
        """Collect `duration_seconds` worth of system feature samples."""
        print(f"{Fore.CYAN}Collecting baseline samples for {duration_seconds}s "
              f"(interval={sample_interval}s)...{Style.RESET_ALL}")
        samples = []
        prev_net  = psutil.net_io_counters()
        prev_disk = psutil.disk_io_counters()
        t_start   = time.time()
        count     = 0

        while time.time() - t_start < duration_seconds:
            time.sleep(sample_interval)
            f = _collect_features(prev_net, prev_disk, sample_interval)
            prev_net  = f.pop("_net")
            prev_disk = f.pop("_disk")
            samples.append(_features_to_vector(f))
            count += 1
            print(f"  Sample {count}: CPU={f['cpu_percent']:.1f}% "
                  f"MEM={f['mem_percent']:.1f}% "
                  f"Procs={int(f['process_count'])}", end="\r")

        print()
        logger.info(f"Collected {len(samples)} baseline samples.")
        self._save_baseline_to_db(samples)
        return samples

    def _save_baseline_to_db(self, samples: list[list[float]]) -> None:
        try:
            conn = get_db_connection()
            ts = now_str()
            with conn:
                for s in samples:
                    conn.execute(
                        "INSERT INTO system_baselines "
                        "(timestamp, cpu_avg, mem_avg, net_bytes_sent, net_bytes_recv, process_count) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (ts, s[0], s[1], s[2], s[3], s[4])
                    )
            conn.close()
        except Exception as e:
            logger.warning(f"Could not save baseline to DB: {e}")

    def load_baseline_from_db(self, limit: int = 500) -> list[list[float]]:
        """Load stored baseline feature vectors from the database."""
        try:
            conn = get_db_connection()
            rows = conn.execute(
                "SELECT cpu_avg, mem_avg, net_bytes_sent, net_bytes_recv, process_count "
                "FROM system_baselines ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            conn.close()
            return [[r[0], r[1], r[2], r[3], r[4], 0.0, 0.0, 0.0] for r in rows]
        except Exception:
            return []

    # ── Model Training ────────────────────────────────────────────────────

    def train(self, samples: list[list[float]] | None = None) -> bool:
        """Train an Isolation Forest on the provided (or DB-loaded) samples."""
        from sklearn.ensemble import IsolationForest
        from sklearn.preprocessing import StandardScaler
        from sklearn.pipeline import Pipeline

        if samples is None:
            samples = self.load_baseline_from_db()

        if len(samples) < MIN_SAMPLES:
            print(f"{Fore.YELLOW}Not enough samples to train ({len(samples)}/{MIN_SAMPLES}). "
                  f"Run --collect-baseline first.{Style.RESET_ALL}")
            return False

        X = np.array(samples)
        self.model = Pipeline([
            ("scaler", StandardScaler()),
            ("clf",    IsolationForest(
                contamination=CONTAMINATION,
                n_estimators=100,
                random_state=42,
                n_jobs=-1
            )),
        ])
        self.model.fit(X)
        self._save_model()
        print(f"{Fore.GREEN}✓ Anomaly model trained on {len(samples)} samples.{Style.RESET_ALL}")
        return True

    # ── Scoring ───────────────────────────────────────────────────────────

    def score_current(self) -> dict:
        """Score the current system state against the trained model."""
        f = _collect_features()
        f.pop("_net", None)
        f.pop("_disk", None)
        vector = _features_to_vector(f)

        result = {
            "timestamp":  now_str(),
            "features":   dict(zip(FEATURE_NAMES, vector)),
            "anomaly":    False,
            "risk_score": 0.0,
            "label":      "normal",
            "model_available": self.model is not None,
        }

        if self.model is None:
            result["label"] = "no_model"
            return result

        X = np.array([vector])
        try:
            prediction = self.model.predict(X)[0]       # 1=normal, -1=anomaly
            score      = self.model.decision_function(X)[0]  # distance from boundary

            # Convert decision function to 0-1 risk probability (inverted)
            risk = max(0.0, min(1.0, 0.5 - score * 0.5))

            result["anomaly"]    = prediction == -1
            result["risk_score"] = round(risk, 4)
            result["label"]      = "ANOMALY" if prediction == -1 else "normal"

            if prediction == -1:
                save_alert("WARNING", "ANOMALY",
                           f"System behavior anomaly detected (risk={risk:.2f})",
                           str(result["features"]))
        except Exception as e:
            logger.warning(f"Anomaly scoring error: {e}")
            result["label"] = "scoring_error"

        return result

    def run_continuous_monitoring(self, duration: int = 300, interval: int = 10) -> None:
        """Monitor for anomalies over a given duration."""
        print_header(f"ANOMALY MONITORING ({duration}s, interval={interval}s)")
        if self.model is None:
            print(f"{Fore.YELLOW}⚠ No trained model. Run: python main.py --train-model{Style.RESET_ALL}")
            return

        end_time = time.time() + duration
        anomaly_count = 0
        while time.time() < end_time:
            result = self.score_current()
            icon = f"{Fore.RED}⚠ ANOMALY{Style.RESET_ALL}" if result["anomaly"] else f"{Fore.GREEN}✓ Normal {Style.RESET_ALL}"
            risk  = result["risk_score"]
            color = Fore.RED if risk > 0.7 else (Fore.YELLOW if risk > 0.4 else Fore.GREEN)
            print(f"  {now_str()} {icon}  Risk: {color}{risk:.3f}{Style.RESET_ALL}  "
                  f"CPU={result['features'].get('cpu_percent',0):.1f}%  "
                  f"MEM={result['features'].get('mem_percent',0):.1f}%  "
                  f"Procs={int(result['features'].get('process_count',0))}")
            if result["anomaly"]:
                anomaly_count += 1
            time.sleep(interval)

        print(f"\n  Anomalies detected: {anomaly_count}")

    # ── Display Methods ───────────────────────────────────────────────────

    def display_current_score(self) -> None:
        print_header("ANOMALY DETECTION — CURRENT STATE")
        result = self.score_current()
        if not result["model_available"]:
            print(f"{Fore.YELLOW}⚠ No trained model available.{Style.RESET_ALL}")
            print(f"  Run:  python main.py --collect-baseline")
            print(f"  Then: python main.py --train-model")
            return

        label = result["label"]
        risk  = result["risk_score"]
        color = Fore.RED if result["anomaly"] else Fore.GREEN
        icon  = "🔴 ANOMALY DETECTED" if result["anomaly"] else "🟢 Normal Behavior"
        print(f"\n  Status:     {color}{icon}{Style.RESET_ALL}")
        print(f"  Risk Score: {color}{risk:.4f}{Style.RESET_ALL}  (0=safe, 1=anomalous)")
        print_section("Feature Values")
        rows = [[k, f"{v:.2f}"] for k, v in result["features"].items()]
        print(tabulate(rows, headers=["Feature", "Value"], tablefmt="simple"))

    def display_model_status(self) -> None:
        print_section("Anomaly Detection Model Status")
        if self.model is None:
            print(f"  {Fore.YELLOW}Model: NOT TRAINED{Style.RESET_ALL}")
            print(f"  Run --collect-baseline then --train-model to enable.")
        else:
            print(f"  {Fore.GREEN}Model: LOADED ✓{Style.RESET_ALL}")
            print(f"  Path: {MODEL_PATH}")
            db_count = len(self.load_baseline_from_db(9999))
            print(f"  Baseline samples in DB: {db_count}")

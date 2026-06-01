"""
Модуль 1: AI Log Analyzer
─────────────────────────
Парсинг журналів безпеки (syslog/auth.log формат),
вилучення ознак та виявлення аномалій за допомогою
Isolation Forest (unsupervised ML).

Відповідає Розділу 2.2 роботи — «Виявлення аномалій».
"""

import re
import random
import numpy as np
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


# ── Константи ──────────────────────────────────────────────────────────────

SEVERITY = {"INFO": 0, "WARNING": 1, "ERROR": 2, "CRITICAL": 3}

NORMAL_EVENTS = [
    "User {user} logged in from {ip}",
    "Successful SSH authentication for {user}",
    "Service nginx reloaded",
    "Cron job executed: /usr/bin/backup.sh",
    "File /etc/hosts accessed by {user}",
    "Package update completed",
    "Firewall rule applied: ACCEPT {ip}",
    "DNS query resolved: {domain}",
    "TLS handshake completed with {ip}",
    "Database connection established by {user}",
]

ANOMALY_EVENTS = [
    "FAILED password for {user} from {ip} port {port}",
    "Invalid user {user} from {ip}",
    "Authentication failure for {user} from {ip}",
    "Possible port scan detected from {ip}",
    "Brute force attack detected: {n} attempts from {ip}",
    "Unusual outbound connection to {ip}:{port}",
    "Privilege escalation attempt by {user}",
    "Suspicious process spawned: /tmp/.hidden/payload",
    "Unauthorized access to /etc/shadow by {user}",
    "Large data exfiltration detected: {size}MB to {ip}",
    "Rootkit signature detected in memory",
    "Command injection attempt: ; rm -rf /",
]

USERS  = ["admin", "root", "john", "alice", "bob", "guest", "service"]
NORMAL_IPS = [f"192.168.1.{i}" for i in range(1, 50)]
SUSPICIOUS_IPS = ["10.0.0.99", "185.220.101.47", "45.33.32.156",
                  "198.51.100.23", "203.0.113.77"]
DOMAINS = ["google.com", "github.com", "ubuntu.com", "microsoft.com"]


def _rand_ip(suspicious=False):
    return random.choice(SUSPICIOUS_IPS if suspicious else NORMAL_IPS)

def _rand_user():
    return random.choice(USERS)

def _fill_template(template, suspicious=False):
    return template.format(
        user   = _rand_user(),
        ip     = _rand_ip(suspicious),
        port   = random.randint(1024, 65535),
        domain = random.choice(DOMAINS),
        n      = random.randint(10, 500),
        size   = random.randint(100, 2000),
    )


# ── Клас ───────────────────────────────────────────────────────────────────

class LogAnalyzer:
    """
    Аналізатор журналів безпеки з ML-виявленням аномалій.

    Алгоритм: Isolation Forest
    Принцип: аномальні події ізолюються деревами рішень швидше,
             ніж нормальні — через їхню рідкісність та незвичність.
    """

    def __init__(self):
        self.logs: list[dict] = []
        self.model  = IsolationForest(
            n_estimators=100,
            contamination=0.08,   # очікуємо ~8% аномалій
            random_state=42,
        )
        self.scaler = StandardScaler()
        self._trained = False

    # ── Генерація синтетичних логів ──────────────────────────────────────

    def load_synthetic_logs(self, n: int = 500, anomaly_ratio: float = 0.08):
        """Генерує синтетичний датасет журналів подій."""
        self.logs = []
        base_time = datetime(2026, 1, 15, 8, 0, 0)
        n_anomaly = int(n * anomaly_ratio)

        for i in range(n):
            is_anomaly = i < n_anomaly
            # аномалії — скупчуються у нічний час (23:00–04:00)
            if is_anomaly:
                hour = random.choice([23, 0, 1, 2, 3])
                severity_key = random.choice(["ERROR", "CRITICAL"])
                template = random.choice(ANOMALY_EVENTS)
            else:
                hour = random.randint(7, 22)
                severity_key = random.choices(
                    ["INFO", "WARNING", "ERROR"],
                    weights=[80, 15, 5]
                )[0]
                template = random.choice(NORMAL_EVENTS)

            ts = base_time + timedelta(
                days=random.randint(0, 30),
                hours=hour,
                minutes=random.randint(0, 59),
                seconds=random.randint(0, 59),
            )
            message = _fill_template(template, suspicious=is_anomaly)
            self.logs.append({
                "timestamp":    ts,
                "severity":     severity_key,
                "message":      message,
                "is_anomaly":   is_anomaly,
                "source_ip":    _rand_ip(is_anomaly),
                "user":         _rand_user(),
            })

        random.shuffle(self.logs)
        print(f"  Завантажено {n} записів журналів "
              f"({n_anomaly} аномалій, {n - n_anomaly} нормальних).")

    # ── Вилучення ознак ──────────────────────────────────────────────────

    def _extract_features(self, log: dict) -> list:
        ts: datetime = log["timestamp"]
        msg: str     = log["message"].lower()

        hour            = ts.hour
        is_night        = int(hour >= 22 or hour <= 5)
        is_weekend      = int(ts.weekday() >= 5)
        severity_num    = SEVERITY.get(log["severity"], 0)
        msg_length      = len(msg)
        has_failed      = int("fail" in msg or "invalid" in msg or "error" in msg)
        has_suspicious  = int(any(w in msg for w in
                            ["injection", "exfil", "rootkit", "hidden",
                             "payload", "brute", "scan", "escalat"]))
        has_shadow      = int("shadow" in msg or "passwd" in msg)
        num_digits      = sum(c.isdigit() for c in msg)
        has_tmp         = int("/tmp" in msg)
        is_suspicious_ip = int(log["source_ip"] in SUSPICIOUS_IPS)

        return [
            hour, is_night, is_weekend, severity_num,
            msg_length, has_failed, has_suspicious,
            has_shadow, num_digits, has_tmp, is_suspicious_ip,
        ]

    # ── Навчання та аналіз ───────────────────────────────────────────────

    def train(self):
        """Навчає Isolation Forest на поточних логах."""
        if not self.logs:
            raise RuntimeError("Спочатку завантажте логи.")
        X = [self._extract_features(log) for log in self.logs]
        X_scaled = self.scaler.fit_transform(X)
        self.model.fit(X_scaled)
        self._trained = True
        print("  Модель Isolation Forest навчена успішно.")

    def analyze(self) -> dict:
        """Класифікує кожен запис і повертає зведені результати."""
        if not self._trained:
            raise RuntimeError("Спочатку викличте train().")

        X = [self._extract_features(log) for log in self.logs]
        X_scaled = self.scaler.transform(X)
        preds   = self.model.predict(X_scaled)   # 1=normal, -1=anomaly
        scores  = self.model.score_samples(X_scaled)

        detected_anomalies = []
        false_negatives = false_positives = true_positives = true_negatives = 0

        for i, (log, pred, score) in enumerate(zip(self.logs, preds, scores)):
            is_detected = (pred == -1)
            is_real     = log["is_anomaly"]

            if is_detected:
                log["anomaly_score"] = float(score)
                detected_anomalies.append(log)

            if is_real  and is_detected:  true_positives  += 1
            if is_real  and not is_detected: false_negatives += 1
            if not is_real and is_detected:  false_positives += 1
            if not is_real and not is_detected: true_negatives += 1

        total_real = sum(1 for l in self.logs if l["is_anomaly"])
        precision = true_positives / (true_positives + false_positives + 1e-9)
        recall    = true_positives / (total_real + 1e-9)
        f1        = 2 * precision * recall / (precision + recall + 1e-9)

        return {
            "total_logs":          len(self.logs),
            "detected_anomalies":  detected_anomalies,
            "true_positives":      true_positives,
            "false_positives":     false_positives,
            "false_negatives":     false_negatives,
            "true_negatives":      true_negatives,
            "precision":           precision,
            "recall":              recall,
            "f1":                  f1,
            "top_anomalies":       sorted(
                detected_anomalies,
                key=lambda x: x["anomaly_score"]
            )[:5],
        }

    def print_summary(self, results: dict):
        r = results
        print(f"  Всього записів:       {r['total_logs']}")
        print(f"  Виявлено аномалій:    {len(r['detected_anomalies'])}")
        print(f"  True Positives:       {r['true_positives']}")
        print(f"  False Positives:      {r['false_positives']}")
        print(f"  False Negatives:      {r['false_negatives']}")
        print(f"  Precision:            {r['precision']:.2%}")
        print(f"  Recall:               {r['recall']:.2%}")
        print(f"  F1-score:             {r['f1']:.2%}")
        print()
        print("  Топ-3 найпідозріліших подій:")
        for i, log in enumerate(r["top_anomalies"][:3], 1):
            ts = log["timestamp"].strftime("%Y-%m-%d %H:%M")
            print(f"  {i}. [{log['severity']}] {ts}  {log['message'][:70]}")

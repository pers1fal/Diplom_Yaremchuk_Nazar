"""
Модуль 3: Network Traffic Anomaly Detector
───────────────────────────────────────────
Виявлення аномалій у мережевому трафіку за допомогою
Isolation Forest + Local Outlier Factor (LOF).

Моделює ознаки мережевих потоків (NetFlow/IPFIX):
байти, пакети, тривалість, порти, частота з'єднань.

Відповідає Розділу 2.2 — «IDS/IPS» та Розділу 4.1 — «Darktrace».
"""

import numpy as np
import random
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler


# ─────────────────────────────────────────────────────────────────────────────
# Генерація синтетичних мережевих потоків
# ─────────────────────────────────────────────────────────────────────────────

ATTACK_TYPES = [
    "Port Scan",
    "DDoS (volumetric)",
    "Data Exfiltration",
    "Brute Force SSH",
    "C2 Beaconing",
    "Lateral Movement",
]

def _generate_normal_flow() -> dict:
    """Нормальний мережевий потік — типові HTTP/HTTPS/DNS сесії."""
    proto = random.choice(["TCP", "UDP", "TCP", "TCP"])
    port  = random.choice([80, 443, 443, 53, 8080, 22, 25, 110, 993])
    return {
        "src_port":         random.randint(1024, 65535),
        "dst_port":         port,
        "protocol":         1 if proto == "TCP" else 0,
        "bytes_sent":       random.randint(200, 50_000),
        "bytes_recv":       random.randint(500, 200_000),
        "packets_sent":     random.randint(3, 200),
        "packets_recv":     random.randint(3, 400),
        "duration_sec":     random.uniform(0.1, 60.0),
        "connections_per_min": random.randint(1, 30),
        "unique_dst_ports": random.randint(1, 5),
        "unique_dst_ips":   random.randint(1, 10),
        "is_internal_src":  1,
        "flag_syn_ratio":   random.uniform(0.0, 0.15),
        "attack_type":      None,
    }

def _generate_attack_flow(attack_type: str) -> dict:
    """Аномальний потік відповідно до типу атаки."""
    base = _generate_normal_flow()
    base["attack_type"] = attack_type

    if attack_type == "Port Scan":
        base["unique_dst_ports"]   = random.randint(50, 1024)
        base["connections_per_min"] = random.randint(200, 2000)
        base["bytes_sent"]         = random.randint(40, 200)
        base["packets_sent"]       = random.randint(500, 5000)
        base["flag_syn_ratio"]     = random.uniform(0.8, 1.0)

    elif attack_type == "DDoS (volumetric)":
        base["bytes_sent"]         = random.randint(5_000_000, 100_000_000)
        base["packets_sent"]       = random.randint(100_000, 5_000_000)
        base["connections_per_min"] = random.randint(5000, 50000)
        base["duration_sec"]       = random.uniform(0.001, 2.0)

    elif attack_type == "Data Exfiltration":
        base["bytes_sent"]         = random.randint(500_000_000, 2_000_000_000)
        base["bytes_recv"]         = random.randint(100, 1000)
        base["duration_sec"]       = random.uniform(300, 3600)
        base["dst_port"]           = random.choice([443, 8443, 4444, 9001])
        base["is_internal_src"]    = 1

    elif attack_type == "Brute Force SSH":
        base["dst_port"]           = 22
        base["connections_per_min"] = random.randint(100, 1000)
        base["bytes_sent"]         = random.randint(200, 500)
        base["packets_sent"]       = random.randint(5, 15)
        base["duration_sec"]       = random.uniform(0.05, 0.5)
        base["unique_dst_ips"]     = 1

    elif attack_type == "C2 Beaconing":
        # Регулярні невеликі з'єднання через рівні інтервали — типово для C2
        base["bytes_sent"]         = random.randint(50, 300)
        base["bytes_recv"]         = random.randint(50, 300)
        base["connections_per_min"] = random.uniform(0.9, 1.1)  # точно 1 раз на хвилину
        base["duration_sec"]       = random.uniform(0.01, 0.1)
        base["dst_port"]           = random.choice([80, 443, 8080])

    elif attack_type == "Lateral Movement":
        base["is_internal_src"]    = 1
        base["unique_dst_ips"]     = random.randint(20, 100)
        base["unique_dst_ports"]   = random.randint(10, 50)
        base["dst_port"]           = random.choice([445, 135, 3389, 22, 5985])
        base["connections_per_min"] = random.randint(50, 500)

    return base

def _flow_to_vector(flow: dict) -> list:
    return [
        flow["src_port"],
        flow["dst_port"],
        flow["protocol"],
        flow["bytes_sent"],
        flow["bytes_recv"],
        flow["packets_sent"],
        flow["packets_recv"],
        flow["duration_sec"],
        flow["connections_per_min"],
        flow["unique_dst_ports"],
        flow["unique_dst_ips"],
        flow["is_internal_src"],
        flow["flag_syn_ratio"],
        flow["bytes_sent"] / (flow["packets_sent"] + 1),    # bytes/packet ratio
        flow["bytes_recv"] / (flow["bytes_sent"] + 1),      # recv/sent ratio
    ]


# ─────────────────────────────────────────────────────────────────────────────
# Клас
# ─────────────────────────────────────────────────────────────────────────────

class NetworkAnomalyDetector:
    """
    Детектор аномалій у мережевому трафіку.

    Використовує ансамбль двох алгоритмів:
    - Isolation Forest  — глобальні аномалії (DDoS, exfiltration)
    - Local Outlier Factor — локальні аномалії (beaconing, lateral)
    """

    def __init__(self):
        self.iso_forest = IsolationForest(
            n_estimators=200,
            contamination=0.05,
            random_state=42,
            n_jobs=-1,
        )
        self.lof = LocalOutlierFactor(
            n_neighbors=20,
            contamination=0.05,
            novelty=True,
        )
        self.scaler  = StandardScaler()
        self.flows:  list[dict] = []
        self._trained = False

    def train(self, n_samples: int = 800, anomaly_ratio: float = 0.06):
        """Генерує датасет та навчає обидві моделі."""
        self.flows = []
        n_anomaly = int(n_samples * anomaly_ratio)
        n_normal  = n_samples - n_anomaly

        # нормальний трафік
        for _ in range(n_normal):
            self.flows.append(_generate_normal_flow())

        # аномальний трафік — рівномірно по типах
        per_type = max(1, n_anomaly // len(ATTACK_TYPES))
        for attack in ATTACK_TYPES:
            for _ in range(per_type):
                self.flows.append(_generate_attack_flow(attack))

        random.shuffle(self.flows)

        X = np.array([_flow_to_vector(f) for f in self.flows])
        X_scaled = self.scaler.fit_transform(X)

        self.iso_forest.fit(X_scaled)
        self.lof.fit(X_scaled)
        self._trained = True

        print(f"  Датасет: {len(self.flows)} потоків "
              f"({n_normal} нормальних, {n_anomaly} аномальних).")
        print("  Isolation Forest + LOF навчено успішно.")

    def analyze(self) -> dict:
        """Аналізує всі потоки та повертає результати."""
        if not self._trained:
            raise RuntimeError("Спочатку викличте train().")

        X = np.array([_flow_to_vector(f) for f in self.flows])
        X_scaled = self.scaler.transform(X)

        iso_preds = self.iso_forest.predict(X_scaled)    # 1 / -1
        lof_preds = self.lof.predict(X_scaled)
        iso_scores = self.iso_forest.score_samples(X_scaled)

        # ансамблеве рішення: якщо хоча б одна модель каже -1 — аномалія
        ensemble = np.where((iso_preds == -1) | (lof_preds == -1), -1, 1)

        detected, by_type = [], {}
        tp = fp = fn = tn = 0

        for flow, pred, score in zip(self.flows, ensemble, iso_scores):
            is_detected = (pred == -1)
            is_real     = (flow["attack_type"] is not None)

            if is_detected:
                flow["anomaly_score"] = float(score)
                detected.append(flow)
                atype = flow["attack_type"] or "Unknown"
                by_type[atype] = by_type.get(atype, 0) + 1

            if is_real and is_detected:     tp += 1
            elif is_real and not is_detected: fn += 1
            elif not is_real and is_detected: fp += 1
            else:                             tn += 1

        total_real = sum(1 for f in self.flows if f["attack_type"])
        precision  = tp / (tp + fp + 1e-9)
        recall     = tp / (total_real + 1e-9)
        f1         = 2 * precision * recall / (precision + recall + 1e-9)

        return {
            "total_flows":      len(self.flows),
            "detected":         detected,
            "by_attack_type":   by_type,
            "true_positives":   tp,
            "false_positives":  fp,
            "false_negatives":  fn,
            "true_negatives":   tn,
            "precision":        precision,
            "recall":           recall,
            "f1":               f1,
        }

    def print_summary(self, results: dict):
        r = results
        print(f"  Всього потоків:       {r['total_flows']}")
        print(f"  Виявлено аномалій:    {len(r['detected'])}")
        print(f"  Precision:            {r['precision']:.2%}")
        print(f"  Recall:               {r['recall']:.2%}")
        print(f"  F1-score:             {r['f1']:.2%}")
        if r["by_attack_type"]:
            print("  Виявлені типи атак:")
            for atype, cnt in sorted(r["by_attack_type"].items(),
                                     key=lambda x: -x[1]):
                print(f"    {'•'} {atype:25s}  {cnt} потоків")

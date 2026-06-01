"""
╔══════════════════════════════════════════════════════════════╗
║           AI CyberShield Toolkit  v1.0                      ║
║  Бакалаврська робота: ШІ у кіберзахисті                     ║
║  Автор: Яремчук Назар Романович, ФЕІ-45, 2026               ║
╚══════════════════════════════════════════════════════════════╝

Запуск: python main.py [--demo] [--log <file>] [--report]
"""

import argparse
import sys
from modules.log_analyzer      import LogAnalyzer
from modules.phishing_detector import PhishingDetector
from modules.network_anomaly   import NetworkAnomalyDetector
from modules.report_generator  import ReportGenerator


BANNER = r"""
  ╔═══════════════════════════════════════════════════╗
  ║   ___    ___   ___       _                        ║
  ║  / _ \  |_ _| / __|_  _ | |__  ___ _ _           ║
  ║ | (_) |  | | | (__| || || '_ \/ -_) '_|          ║
  ║  \___/  |___|  \___|\_, ||_.__/\___|_|            ║
  ║  Shield Toolkit     |__/   v1.0  (2026)           ║
  ╚═══════════════════════════════════════════════════╝
"""


def separator(title=""):
    w = 62
    if title:
        pad = (w - len(title) - 2) // 2
        print(f"\n  {'─'*pad} {title} {'─'*pad}\n")
    else:
        print(f"\n  {'═'*w}\n")


def run_demo():
    print(BANNER)
    separator("ІНІЦІАЛІЗАЦІЯ МОДУЛІВ")

    # ── 1. Log Analyzer ────────────────────────────────────────────
    separator("МОДУЛЬ 1 — АНАЛІЗ ЖУРНАЛІВ БЕЗПЕКИ")
    la = LogAnalyzer()
    la.load_synthetic_logs(n=500)
    la.train()
    log_results = la.analyze()
    la.print_summary(log_results)

    # ── 2. Phishing Detector ───────────────────────────────────────
    separator("МОДУЛЬ 2 — ВИЯВЛЕННЯ ФІШИНГУ (URL + ТЕКСТ)")
    pd_mod = PhishingDetector()
    pd_mod.train()
    phish_results = pd_mod.run_demo()

    # ── 3. Network Anomaly Detector ────────────────────────────────
    separator("МОДУЛЬ 3 — ВИЯВЛЕННЯ АНОМАЛІЙ У ТРАФІКУ")
    nad = NetworkAnomalyDetector()
    nad.train(n_samples=800)
    net_results = nad.analyze()
    nad.print_summary(net_results)

    # ── 4. HTML Report ─────────────────────────────────────────────
    separator("МОДУЛЬ 4 — ГЕНЕРАЦІЯ ЗВІТУ")
    rg = ReportGenerator()
    report_path = rg.generate(log_results, phish_results, net_results)
    print(f"  ✅  HTML-звіт збережено: {report_path}")

    separator("ЗАВЕРШЕНО")
    print("  Всі модулі виконано успішно.")
    print("  Відкрийте reports/security_report.html для перегляду звіту.\n")


def main():
    parser = argparse.ArgumentParser(
        description="AI CyberShield Toolkit — система кіберзахисту на базі ШІ"
    )
    parser.add_argument("--demo",   action="store_true", help="Запустити демо-режим")
    parser.add_argument("--log",    type=str,            help="Шлях до файлу логів")
    parser.add_argument("--report", action="store_true", help="Генерувати HTML-звіт")
    args = parser.parse_args()

    # якщо жодного аргументу — запускаємо демо
    if len(sys.argv) == 1 or args.demo:
        run_demo()
    else:
        print("Використовуйте --demo для демонстрації або --help для довідки.")


if __name__ == "__main__":
    main()

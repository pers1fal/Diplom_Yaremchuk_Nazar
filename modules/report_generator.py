"""
Модуль 4: HTML Report Generator
─────────────────────────────────
Генерує красивий HTML-звіт безпеки на основі
результатів усіх трьох модулів аналізу.
"""

import os
from datetime import datetime


class ReportGenerator:

    def __init__(self, output_dir: str = "reports"):
        os.makedirs(output_dir, exist_ok=True)
        self.output_dir = output_dir

    def generate(self, log_results: dict, phish_results: dict,
                 net_results: dict) -> str:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        path = os.path.join(self.output_dir, "security_report.html")

        # ── зведені метрики ─────────────────────────────────────────────
        total_threats = (
            len(log_results.get("detected_anomalies", [])) +
            sum(1 for r in phish_results.get("url_results", []) if r["phishing"]) +
            sum(1 for r in phish_results.get("email_results", []) if r["phishing"]) +
            len(net_results.get("detected", []))
        )

        risk_level = "КРИТИЧНИЙ" if total_threats > 20 else \
                     "ВИСОКИЙ"   if total_threats > 10 else \
                     "СЕРЕДНІЙ"  if total_threats >  5 else "НИЗЬКИЙ"
        risk_color = {"КРИТИЧНИЙ":"#dc2626","ВИСОКИЙ":"#ea580c",
                      "СЕРЕДНІЙ":"#d97706","НИЗЬКИЙ":"#16a34a"}[risk_level]

        # ── побудова таблиці топ-аномалій логів ─────────────────────────
        top_logs_rows = ""
        for log in log_results.get("top_anomalies", [])[:5]:
            ts  = log["timestamp"].strftime("%Y-%m-%d %H:%M")
            sev = log["severity"]
            sev_color = {"INFO":"#3b82f6","WARNING":"#f59e0b",
                         "ERROR":"#ef4444","CRITICAL":"#7c3aed"}.get(sev,"#6b7280")
            msg = log["message"][:80]
            top_logs_rows += f"""
            <tr>
              <td>{ts}</td>
              <td><span class="badge" style="background:{sev_color}">{sev}</span></td>
              <td class="mono">{msg}</td>
            </tr>"""

        # ── URL результати ───────────────────────────────────────────────
        url_rows = ""
        for r in phish_results.get("url_results", []):
            color = "#dc2626" if r["phishing"] else "#16a34a"
            label = r["label"]
            conf  = f"{r['confidence']:.0%}"
            url   = r["url"][:65]
            warn  = ", ".join(r.get("warnings", [])[:3]) or "—"
            url_rows += f"""
            <tr>
              <td class="mono" style="font-size:12px">{url}</td>
              <td><span class="badge" style="background:{color}">{label}</span></td>
              <td>{conf}</td>
              <td style="font-size:11px;color:#6b7280">{warn}</td>
            </tr>"""

        # ── Email результати ─────────────────────────────────────────────
        email_rows = ""
        for r in phish_results.get("email_results", []):
            color = "#dc2626" if r["phishing"] else "#16a34a"
            label = r["label"]
            conf  = f"{r['confidence']:.0%}"
            text  = r.get("text","")[:70]
            trigs = ", ".join(r.get("urgency_triggers",[])[:3]) or "—"
            email_rows += f"""
            <tr>
              <td style="font-size:12px">{text}…</td>
              <td><span class="badge" style="background:{color}">{label}</span></td>
              <td>{conf}</td>
              <td style="font-size:11px;color:#6b7280">{trigs}</td>
            </tr>"""

        # ── Типи атак у мережі ───────────────────────────────────────────
        attack_bars = ""
        by_type = net_results.get("by_attack_type", {})
        max_cnt = max(by_type.values(), default=1)
        colors_map = ["#dc2626","#ea580c","#d97706","#16a34a","#2563eb","#7c3aed"]
        for i, (atype, cnt) in enumerate(
                sorted(by_type.items(), key=lambda x:-x[1])):
            pct = cnt / max_cnt * 100
            c   = colors_map[i % len(colors_map)]
            attack_bars += f"""
            <div style="margin-bottom:10px">
              <div style="display:flex;justify-content:space-between;
                          font-size:13px;margin-bottom:3px">
                <span>{atype}</span><span><b>{cnt}</b> потоків</span>
              </div>
              <div style="background:#f1f5f9;border-radius:4px;height:12px">
                <div style="background:{c};width:{pct:.0f}%;height:12px;
                            border-radius:4px;transition:width .3s"></div>
              </div>
            </div>"""

        # ── HTML ─────────────────────────────────────────────────────────
        html = f"""<!DOCTYPE html>
<html lang="uk">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>AI CyberShield — Звіт безпеки</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{font-family:'Segoe UI',Arial,sans-serif;background:#f8fafc;color:#1e293b;
         font-size:14px;line-height:1.5}}
    header{{background:linear-gradient(135deg,#0f172a 0%,#1e3a5f 100%);
            color:#fff;padding:28px 40px}}
    header h1{{font-size:24px;font-weight:700;letter-spacing:.5px}}
    header p{{color:#94a3b8;font-size:13px;margin-top:4px}}
    .container{{max-width:1200px;margin:0 auto;padding:24px 32px}}
    .grid-4{{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:24px}}
    .grid-2{{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-bottom:24px}}
    .card{{background:#fff;border-radius:12px;padding:20px;
           box-shadow:0 1px 3px rgba(0,0,0,.08)}}
    .card h2{{font-size:15px;font-weight:600;color:#475569;
              margin-bottom:14px;padding-bottom:8px;
              border-bottom:2px solid #f1f5f9}}
    .metric{{text-align:center}}
    .metric .val{{font-size:32px;font-weight:700;line-height:1.1}}
    .metric .lbl{{font-size:12px;color:#94a3b8;margin-top:4px}}
    .risk-badge{{display:inline-block;padding:6px 16px;border-radius:20px;
                 font-size:13px;font-weight:700;color:#fff;
                 background:{risk_color};margin-top:6px}}
    table{{width:100%;border-collapse:collapse;font-size:13px}}
    th{{background:#f8fafc;font-weight:600;color:#475569;
        padding:8px 12px;text-align:left;border-bottom:2px solid #e2e8f0}}
    td{{padding:8px 12px;border-bottom:1px solid #f1f5f9;vertical-align:top}}
    tr:hover td{{background:#f8fafc}}
    .badge{{display:inline-block;padding:2px 10px;border-radius:12px;
            font-size:11px;font-weight:700;color:#fff}}
    .mono{{font-family:'Courier New',monospace}}
    .section-title{{font-size:18px;font-weight:700;color:#0f172a;
                    margin:28px 0 14px;padding-left:12px;
                    border-left:4px solid #3b82f6}}
    .metric-row{{display:flex;gap:24px;flex-wrap:wrap;margin-bottom:10px}}
    .m{{background:#f8fafc;border-radius:8px;padding:10px 16px;
        min-width:120px;text-align:center}}
    .m .v{{font-size:20px;font-weight:700;color:#1e293b}}
    .m .l{{font-size:11px;color:#94a3b8;margin-top:2px}}
    footer{{text-align:center;padding:20px;color:#94a3b8;font-size:12px;
            border-top:1px solid #e2e8f0;margin-top:32px}}
  </style>
</head>
<body>

<header>
  <h1>🛡️ AI CyberShield — Звіт безпеки</h1>
  <p>Бакалаврська робота: Використання технологій ШІ у кіберзахисті &nbsp;|&nbsp;
     Яремчук Н.Р., ФЕІ-45 &nbsp;|&nbsp; Згенеровано: {now}</p>
</header>

<div class="container">

  <!-- ── Зведена панель ── -->
  <p class="section-title">📊 Зведений дашборд</p>
  <div class="grid-4">
    <div class="card metric">
      <div class="val" style="color:#dc2626">{total_threats}</div>
      <div class="lbl">Загроз виявлено</div>
    </div>
    <div class="card metric">
      <div class="val" style="color:#3b82f6">{log_results['total_logs']}</div>
      <div class="lbl">Записів журналів</div>
    </div>
    <div class="card metric">
      <div class="val" style="color:#8b5cf6">{net_results['total_flows']}</div>
      <div class="lbl">Мережевих потоків</div>
    </div>
    <div class="card metric">
      <div class="val" style="color:{risk_color}">&nbsp;</div>
      <div class="lbl">Рівень ризику</div>
      <div class="risk-badge">{risk_level}</div>
    </div>
  </div>

  <!-- ── Метрики ML моделей ── -->
  <p class="section-title">🤖 Якість ML-моделей</p>
  <div class="grid-2">
    <div class="card">
      <h2>Модуль 1 — Аналіз журналів (Isolation Forest)</h2>
      <div class="metric-row">
        <div class="m"><div class="v">{log_results['precision']:.0%}</div>
          <div class="l">Precision</div></div>
        <div class="m"><div class="v">{log_results['recall']:.0%}</div>
          <div class="l">Recall</div></div>
        <div class="m"><div class="v">{log_results['f1']:.0%}</div>
          <div class="l">F1-score</div></div>
        <div class="m"><div class="v">{len(log_results['detected_anomalies'])}</div>
          <div class="l">Аномалій</div></div>
      </div>
    </div>
    <div class="card">
      <h2>Модуль 3 — Мережевий трафік (IF + LOF)</h2>
      <div class="metric-row">
        <div class="m"><div class="v">{net_results['precision']:.0%}</div>
          <div class="l">Precision</div></div>
        <div class="m"><div class="v">{net_results['recall']:.0%}</div>
          <div class="l">Recall</div></div>
        <div class="m"><div class="v">{net_results['f1']:.0%}</div>
          <div class="l">F1-score</div></div>
        <div class="m"><div class="v">{len(net_results['detected'])}</div>
          <div class="l">Аномалій</div></div>
      </div>
    </div>
  </div>

  <!-- ── Топ підозрілих подій ── -->
  <p class="section-title">⚠️ Топ підозрілих подій у журналах</p>
  <div class="card">
    <table>
      <tr><th>Час</th><th>Рівень</th><th>Подія</th></tr>
      {top_logs_rows}
    </table>
  </div>

  <!-- ── Фішинг ── -->
  <p class="section-title">🎣 Аналіз фішингу</p>
  <div class="grid-2">
    <div class="card">
      <h2>Класифікація URL (Random Forest)</h2>
      <table>
        <tr><th>URL</th><th>Результат</th><th>Впевненість</th><th>Індикатори</th></tr>
        {url_rows}
      </table>
    </div>
    <div class="card">
      <h2>Аналіз тексту листів (TF-IDF + LogReg)</h2>
      <table>
        <tr><th>Текст листа</th><th>Результат</th><th>Впевненість</th><th>Тригери</th></tr>
        {email_rows}
      </table>
    </div>
  </div>

  <!-- ── Мережеві аномалії ── -->
  <p class="section-title">🌐 Виявлені типи мережевих атак</p>
  <div class="grid-2">
    <div class="card">
      <h2>Розподіл за типами атак</h2>
      {attack_bars if attack_bars else '<p style="color:#94a3b8">Аномалій не виявлено</p>'}
    </div>
    <div class="card">
      <h2>Матриця помилок — мережевий модуль</h2>
      <table>
        <tr><th></th><th>Передбачено: норма</th><th>Передбачено: атака</th></tr>
        <tr><td><b>Реально: норма</b></td>
            <td style="color:#16a34a;font-weight:700">{net_results['true_negatives']}</td>
            <td style="color:#d97706">{net_results['false_positives']}</td></tr>
        <tr><td><b>Реально: атака</b></td>
            <td style="color:#dc2626">{net_results['false_negatives']}</td>
            <td style="color:#16a34a;font-weight:700">{net_results['true_positives']}</td></tr>
      </table>
      <p style="font-size:11px;color:#94a3b8;margin-top:12px">
        TP={net_results['true_positives']}, FP={net_results['false_positives']},
        FN={net_results['false_negatives']}, TN={net_results['true_negatives']}
      </p>
    </div>
  </div>

  <!-- ── Про систему ── -->
  <p class="section-title">ℹ️ Про AI CyberShield Toolkit</p>
  <div class="card">
    <p style="color:#475569;line-height:1.8">
      <b>AI CyberShield Toolkit</b> — демонстраційна система кіберзахисту на базі
      машинного навчання, розроблена в рамках бакалаврської роботи
      "Використання технологій штучного інтелекту у кіберзахисті".<br><br>
      <b>Модуль 1 (Log Analyzer):</b> Isolation Forest для виявлення аномальних подій
      у журналах безпеки (auth.log / syslog формат).<br>
      <b>Модуль 2 (Phishing Detector):</b> Random Forest + TF-IDF/LogReg для
      дворівневого аналізу URL та тексту підозрілих листів.<br>
      <b>Модуль 3 (Network Anomaly):</b> Ансамбль Isolation Forest + LOF для
      виявлення аномальних мережевих потоків (Port Scan, DDoS, C2, Exfil тощо).<br>
      <b>Модуль 4 (Report Generator):</b> Автоматична генерація HTML-звіту
      з дашбордом, таблицями та візуалізацією результатів.
    </p>
  </div>

</div>

<footer>
  AI CyberShield Toolkit v1.0 &nbsp;|&nbsp;
  Яремчук Назар Романович, ФЕІ-45, 2026 &nbsp;|&nbsp;
  Бакалаврська робота: «Використання технологій ШІ у кіберзахисті»
</footer>

</body>
</html>"""

        with open(path, "w", encoding="utf-8") as f:
            f.write(html)

        return path

# 🛡️ AI CyberShield Toolkit

> *Демонстраційна система кіберзахисту на базі машинного навчання, що реалізує три ML-моделі для виявлення аномалій у журналах безпеки, фішингових URL/email та аномального мережевого трафіку.*

---

## 👤 Автор

- **ПІБ**: Яремчук Назар Романович
- **Група**: ФЕІ-45
- **Керівник**: *(ПІБ наукового керівника, науковий ступінь, посада)*
- **Дата виконання**: 2026

---

## 📌 Загальна інформація

- **Тип проєкту**: Консольний застосунок + HTML-звіт
- **Мова програмування**: Python 3.8+
- **Фреймворки / Бібліотеки**: scikit-learn, numpy, pandas
- **Тема бакалаврської роботи**: Використання технологій штучного інтелекту у кіберзахисті

---

## 🧠 Опис функціоналу

- 🔍 **Log Analyzer** — виявлення аномальних подій у журналах безпеки (Isolation Forest)
- 🎣 **Phishing Detector** — дворівнева класифікація фішингових URL та email-листів (Random Forest + TF-IDF/LogReg)
- 🌐 **Network Anomaly Detector** — виявлення аномального мережевого трафіку, 6 типів атак (IF + LOF Ensemble)
- 📊 **Report Generator** — автоматична генерація HTML-звіту з дашбордом та метриками

---

## 🧱 Опис основних класів / файлів

| Файл | Призначення |
|------|-------------|
| `main.py` | Точка входу, оркестрація всіх модулів |
| `modules/log_analyzer.py` | Модуль 1: Isolation Forest для аналізу журналів |
| `modules/phishing_detector.py` | Модуль 2: Random Forest + TF-IDF для виявлення фішингу |
| `modules/network_anomaly.py` | Модуль 3: IF + LOF ансамбль для аналізу трафіку |
| `modules/report_generator.py` | Модуль 4: генерація HTML-звіту безпеки |
| `requirements.txt` | Список залежностей Python |
| `reports/security_report.html` | HTML-звіт (генерується автоматично) |

---

## ▶️ Як запустити проєкт "з нуля"

### 1. Встановлення інструментів

- Python 3.8+ ([python.org](https://www.python.org/downloads/))
- pip (входить до складу Python)

Перевірити версії:
```bash
python --version
pip --version
```

### 2. Клонування репозиторію

```bash
git clone https://github.com/YOUR_USERNAME/ai-cybershield-toolkit.git
cd ai-cybershield-toolkit
```

### 3. Встановлення залежностей

```bash
pip install -r requirements.txt
```

або вручну:

```bash
pip install scikit-learn>=1.3 numpy>=1.24 pandas>=2.0
```

### 4. Запуск

```bash
python main.py
```

або явно у демо-режимі:

```bash
python main.py --demo
```

### 5. Перегляд звіту

Після запуску відкрити у браузері:
```
reports/security_report.html
```

---

## 📊 Результати роботи моделей

| Модуль | Алгоритм | Точність (F1) |
|--------|----------|---------------|
| Log Analyzer | Isolation Forest | ~97% |
| Phishing Detector (URL) | Random Forest | ~100% |
| Phishing Detector (Email) | TF-IDF + LogReg | ~87% |
| Network Anomaly | IF + LOF Ensemble | ~78% |

---

## 🖱️ Інструкція для користувача

1. **Запустити програму** командою `python main.py`

2. **Модуль 1 (Log Analyzer)**:
   - Завантажує 500 синтетичних журнальних записів
   - Навчає Isolation Forest
   - Виводить топ підозрілих подій з оцінками

3. **Модуль 2 (Phishing Detector)**:
   - Класифікує 6 демо-URL як легітимні або фішингові
   - Аналізує 4 тексти email на ознаки маніпуляції
   - Показує індикатори загрози для кожного результату

4. **Модуль 3 (Network Anomaly)**:
   - Аналізує 800 мережевих потоків
   - Виявляє 6 типів атак: Port Scan, DDoS, Data Exfiltration, Brute Force SSH, C2 Beaconing, Lateral Movement
   - Виводить статистику по типах атак

5. **Модуль 4 (Report Generator)**:
   - Автоматично генерує `reports/security_report.html`
   - Відкрити файл у будь-якому браузері для перегляду дашборду

---

## 📷 Приклад виводу програми

```
╔═══════════════════════════════════════════════════╗
║   AI CyberShield Toolkit   v1.0  (2026)           ║
╚═══════════════════════════════════════════════════╝

─── МОДУЛЬ 1 — АНАЛІЗ ЖУРНАЛІВ БЕЗПЕКИ ──────────────
  Завантажено 500 записів (40 аномалій, 460 нормальних)
  Модель Isolation Forest навчена успішно.
  Precision: 97.50% | Recall: 97.50% | F1: 97.50%

  Топ-3 найпідозріліших подій:
  1. [CRITICAL] FAILED password for admin from 185.220.101.47
  2. [ERROR]    Suspicious process: /tmp/.hidden/payload
  3. [CRITICAL] Rootkit signature detected in memory

─── МОДУЛЬ 2 — ВИЯВЛЕННЯ ФІШИНГУ ────────────────────
  Класифікація URL:
  🔴 [ФІШИНГОВИЙ] 96%  http://paypal-secure-login.xyz/verify
  🟢 [ЛЕГІТИМНИЙ] 97%  https://www.google.com

─── МОДУЛЬ 3 — МЕРЕЖЕВИЙ ТРАФІК ─────────────────────
  Виявлено аномалій: 44
    DDoS (volumetric):   8 потоків
    Port Scan:           8 потоків
    Data Exfiltration:   8 потоків

─── МОДУЛЬ 4 — ГЕНЕРАЦІЯ ЗВІТУ ──────────────────────
  ✅  HTML-звіт збережено: reports/security_report.html
```

---

## 🧪 Проблеми і рішення

| Проблема | Рішення |
|----------|---------|
| `ModuleNotFoundError: sklearn` | Виконати `pip install scikit-learn` |
| `ModuleNotFoundError: pandas` | Виконати `pip install pandas` |
| Програма зависає на навчанні | Нормально — Isolation Forest на 800 зразках займає 5-10 сек |
| HTML-звіт не відкривається | Переконатись що папка `reports/` існує (створюється автоматично) |
| Помилка `n_jobs` на Windows | Видалити параметр `n_jobs=-1` у `network_anomaly.py`, рядок з IsolationForest |

---

## 🔗 Зв'язок із розділами бакалаврської роботи

| Модуль | Розділ роботи | Концепція |
|--------|--------------|-----------|
| Log Analyzer | Розділ 2.1, 2.2 | Unsupervised ML, Isolation Forest, IDS/IPS |
| Phishing Detector | Розділ 2.1, 3.2 | Random Forest, TF-IDF, NLP фішинг |
| Network Anomaly | Розділ 2.2, 4.1 | LOF, Darktrace-подібний підхід |
| Report Generator | Розділ 4.3 | Практичне впровадження, звітність SOC |

---

## 🧾 Використані джерела / література

- Scikit-learn Documentation — [scikit-learn.org](https://scikit-learn.org/stable/)
- Liu F. T., Ting K. M., Zhou Z. H. — *Isolation Forest* (IEEE, 2008)
- Breiman L. — *Random Forests* (Machine Learning, 2001)
- Hazell J. — *LLMs for Spear Phishing Campaigns* (arXiv:2305.06972, 2023)
- IBM Security — *Cost of a Data Breach Report 2024*
- MITRE ATT&CK Framework — [attack.mitre.org](https://attack.mitre.org/)
- NIST Cybersecurity Framework — [nist.gov/cybersecurity](https://www.nist.gov/cybersecurity)
- CrowdStrike — *2024 Global Threat Report*

---

## 📁 Структура репозиторію

```
ai-cybershield-toolkit/
├── main.py                      # Точка входу
├── requirements.txt             # Залежності
├── README.md                    # Документація
├── modules/
│   ├── __init__.py
│   ├── log_analyzer.py          # Модуль 1
│   ├── phishing_detector.py     # Модуль 2
│   ├── network_anomaly.py       # Модуль 3
│   └── report_generator.py      # Модуль 4
└── reports/
    └── security_report.html     # Генерується автоматично
```

---

## ⚠️ Обмеження

- Синтетичні датасети — для продакшн-використання потрібні реальні дані (PhishTank, OpenPhish)
- Моделі не зберігаються між запусками (навчання при кожному старті, ~10 сек)
- Email-класифікатор навчений на малому датасеті — для кращої точності потрібно більше прикладів

---

*Розроблено виключно в навчальних цілях у рамках бакалаврської роботи. ФЕІ-45, 2026.*

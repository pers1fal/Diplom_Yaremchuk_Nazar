"""
=============================================================
 AI-Phishing URL Detector
 Бакалаврська робота: "Використання технологій ШІ у кіберзахисті"
 Автор: Яремчук Назар Романович, ФЕІ-45
 Університет, 2026
=============================================================

Опис:
  Програма демонструє застосування машинного навчання (Random Forest)
  для виявлення фішингових URL-адрес на основі їхніх структурних ознак.
  Реалізує підхід, описаний у Розділі 2.2 бакалаврської роботи.

Запуск:
  python phishing_detector.py

Вимоги:
  pip install scikit-learn numpy pandas
"""

import re
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from urllib.parse import urlparse


# ─────────────────────────────────────────────────────────────────────────────
# 1. ВИЛУЧЕННЯ ОЗНАК З URL
# ─────────────────────────────────────────────────────────────────────────────

def extract_features(url: str) -> dict:
    """
    Вилучає структурні та статистичні ознаки з URL-адреси.
    Повертає словник із числовими значеннями ознак.
    """
    features = {}

    try:
        parsed = urlparse(url if url.startswith("http") else "http://" + url)
        hostname = parsed.netloc or ""
        path = parsed.path or ""
        query = parsed.query or ""
    except Exception:
        hostname, path, query = "", "", ""

    # --- Довжина ---
    features["url_length"]      = len(url)
    features["hostname_length"] = len(hostname)
    features["path_length"]     = len(path)

    # --- Підозрілі символи ---
    features["num_dots"]        = url.count(".")
    features["num_hyphens"]     = url.count("-")
    features["num_underscores"] = url.count("_")
    features["num_slashes"]     = url.count("/")
    features["num_at"]          = url.count("@")        # @ у URL — тривожний знак
    features["num_question"]    = url.count("?")
    features["num_equals"]      = url.count("=")
    features["num_ampersand"]   = url.count("&")
    features["num_percent"]     = url.count("%")        # URL-кодування

    # --- IP-адреса замість домену ---
    features["has_ip"] = int(bool(
        re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname)
    ))

    # --- HTTPS ---
    features["is_https"] = int(url.startswith("https"))

    # --- Підозрілі ключові слова у URL ---
    suspicious_keywords = [
        "login", "signin", "verify", "secure", "account",
        "update", "confirm", "banking", "paypal", "ebay",
        "amazon", "apple", "microsoft", "password", "credential",
    ]
    features["num_suspicious_words"] = sum(
        1 for kw in suspicious_keywords if kw in url.lower()
    )

    # --- Рівень вкладеності субдоменів ---
    features["subdomain_depth"] = max(0, hostname.count(".") - 1)

    # --- Довжина найдовшого слова у hostname ---
    words = re.split(r"[\.\-_]", hostname)
    features["longest_word_hostname"] = max((len(w) for w in words if w), default=0)

    # --- Наявність числових символів у hostname ---
    features["digits_in_hostname"] = sum(c.isdigit() for c in hostname)

    # --- Підозрілі TLD ---
    suspicious_tlds = {".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw", ".top", ".click"}
    features["suspicious_tld"] = int(any(hostname.endswith(t) for t in suspicious_tlds))

    # --- Кількість параметрів у query string ---
    features["num_query_params"] = len(query.split("&")) if query else 0

    # --- Наявність hex-кодування ---
    features["has_hex_encoding"] = int(bool(re.search(r"%[0-9a-fA-F]{2}", url)))

    # --- Подвійне кодування ---
    features["has_double_encoding"] = int("%25" in url)

    return features


# ─────────────────────────────────────────────────────────────────────────────
# 2. СИНТЕТИЧНИЙ ДАТАСЕТ (для демонстрації)
# ─────────────────────────────────────────────────────────────────────────────

LEGIT_URLS = [
    "https://www.google.com",
    "https://www.github.com/torvalds/linux",
    "https://en.wikipedia.org/wiki/Artificial_intelligence",
    "https://www.amazon.com/products",
    "https://stackoverflow.com/questions/tagged/python",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://www.microsoft.com/en-us/security",
    "https://docs.python.org/3/library/re.html",
    "https://www.linkedin.com/in/example",
    "https://www.bbc.com/news",
    "https://www.nist.gov/cybersecurity",
    "https://arxiv.org/abs/2305.06972",
    "https://www.cloudflare.com",
    "https://www.mozilla.org/en-US/firefox",
    "https://pypi.org/project/scikit-learn",
    "https://www.apple.com/iphone",
    "https://www.tesla.com/model3",
    "https://www.ibm.com/security",
    "https://www.cisco.com/c/en/us/products/security",
    "https://www.crowdstrike.com/platform",
]

PHISHING_URLS = [
    "http://paypal-secure-login.xyz/verify?user=victim&token=abc123",
    "http://192.168.1.1/admin/login.php",
    "http://secure-apple-id-verification.tk/confirm",
    "http://amazon-account-update.ml/signin?redirect=http%3A%2F%2Fevil.com",
    "http://bankofamerica-login.support/secure/verify",
    "http://microsoft-security-alert.pw/update?id=user123",
    "http://signin-google-account.gq/auth/callback",
    "http://paypa1.com-login.click/confirm-account",
    "http://ebay-suspended-account.xyz/reinstate?user=bob",
    "http://instagram-verify-account.ml/checkpoint",
    "http://10.0.0.1/phishing/harvest.php?campaign=1",
    "http://netfl1x-account-suspended.tk/reactivate",
    "http://zoom-meeting-download.xyz/installer.exe",
    "http://office365-sharepoint-login.support/auth",
    "http://covid-relief-fund.pw/claim?ssn=required",
    "http://dhl-tracking-update.ml/parcel?id=92345%20abc",
    "http://fedex-delivery-confirm.gq/track?n=123456",
    "http://crypto-wallet-verify.click/binance/login",
    "http://steam-gift-card-free.xyz/redeem?code=WIN",
    "http://irs-tax-refund-2026.cf/claim-refund?ssn=enter",
]

# Додаємо ще варіацій для кращого навчання
EXTRA_LEGIT = [
    f"https://news.ycombinator.com/item?id={i}" for i in range(1000, 1015)
] + [
    f"https://www.{name}.com" for name in
    ["facebook", "twitter", "reddit", "netflix", "spotify",
     "adobe", "dropbox", "slack", "zoom", "notion"]
]

EXTRA_PHISHING = [
    f"http://login-{bank}-secure.xyz/verify?user=victim{i}"
    for i, bank in enumerate(["chase", "wells", "citi", "hsbc", "barclays",
                               "ing", "ubs", "bnp", "db", "unicredit"])
] + [
    f"http://192.168.{i}.{j}/admin" for i in range(5) for j in range(2)
]


def build_dataset():
    all_legit    = LEGIT_URLS + EXTRA_LEGIT
    all_phishing = PHISHING_URLS + EXTRA_PHISHING

    rows, labels = [], []
    for url in all_legit:
        rows.append(extract_features(url))
        labels.append(0)
    for url in all_phishing:
        rows.append(extract_features(url))
        labels.append(1)

    df = pd.DataFrame(rows)
    return df, np.array(labels)


# ─────────────────────────────────────────────────────────────────────────────
# 3. НАВЧАННЯ ТА ОЦІНКА МОДЕЛІ
# ─────────────────────────────────────────────────────────────────────────────

def train_model(X, y):
    """Навчає Random Forest класифікатор та повертає модель і тестові дані."""
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=10,
        random_state=42,
        class_weight="balanced",
    )
    clf.fit(X_train, y_train)

    return clf, X_test, y_test, list(X.columns)


def evaluate_model(clf, X_test, y_test, feature_names):
    """Виводить метрики якості класифікатора."""
    y_pred = clf.predict(X_test)

    print("\n" + "═" * 60)
    print("  РЕЗУЛЬТАТИ ОЦІНКИ МОДЕЛІ")
    print("═" * 60)
    print(f"\n  Точність (Accuracy): {accuracy_score(y_test, y_pred):.2%}\n")
    print("  Детальний звіт:")
    print(classification_report(
        y_test, y_pred,
        target_names=["Легітимний URL", "Фішинговий URL"]
    ))

    cm = confusion_matrix(y_test, y_pred)
    print("  Матриця помилок:")
    print(f"  {'':25s}  Передбачено: легіт.  Передбачено: фішинг")
    print(f"  {'Реально: легітимний':25s}  {cm[0][0]:>20d}  {cm[0][1]:>20d}")
    print(f"  {'Реально: фішинговий':25s}  {cm[1][0]:>20d}  {cm[1][1]:>20d}")

    # Топ-5 найважливіших ознак
    importances = clf.feature_importances_
    indices = np.argsort(importances)[::-1][:5]
    print("\n  Топ-5 найважливіших ознак для прийняття рішень:")
    for rank, idx in enumerate(indices, 1):
        print(f"  {rank}. {feature_names[idx]:35s} {importances[idx]:.4f}")
    print()


# ─────────────────────────────────────────────────────────────────────────────
# 4. ІНТЕРАКТИВНА ПЕРЕВІРКА URL
# ─────────────────────────────────────────────────────────────────────────────

def classify_url(clf, feature_names: list, url: str) -> None:
    """Класифікує один URL та виводить результат із поясненням."""
    feats = extract_features(url)
    X = pd.DataFrame([[feats[f] for f in feature_names]], columns=feature_names)

    prediction  = clf.predict(X)[0]
    probability = clf.predict_proba(X)[0]

    label      = "🔴 ФІШИНГОВИЙ" if prediction == 1 else "🟢 ЛЕГІТИМНИЙ"
    confidence = probability[prediction] * 100

    print(f"\n  URL:        {url}")
    print(f"  Результат:  {label}  (впевненість: {confidence:.1f}%)")

    # Підозрілі ознаки
    warnings = []
    if feats["has_ip"]:
        warnings.append("IP-адреса замість домену")
    if not feats["is_https"]:
        warnings.append("Відсутній HTTPS")
    if feats["suspicious_tld"]:
        warnings.append("Підозрілий TLD домену")
    if feats["num_suspicious_words"] > 0:
        warnings.append(f"{feats['num_suspicious_words']} підозрілих ключових слів")
    if feats["subdomain_depth"] > 2:
        warnings.append(f"Глибока вкладеність субдоменів ({feats['subdomain_depth']})")
    if feats["url_length"] > 100:
        warnings.append(f"Надмірно довгий URL ({feats['url_length']} символів)")
    if feats["has_hex_encoding"]:
        warnings.append("Виявлено hex-кодування (обфускація)")
    if feats["num_at"] > 0:
        warnings.append("Символ '@' у URL (потенційна підміна домену)")

    if warnings:
        print("  Індикатори загрози:")
        for w in warnings:
            print(f"    ⚠️  {w}")
    else:
        print("  Підозрілих індикаторів не виявлено.")
    print()


# ─────────────────────────────────────────────────────────────────────────────
# 5. ТОЧКА ВХОДУ
# ─────────────────────────────────────────────────────────────────────────────

def main():
    print("\n" + "═" * 60)
    print("  AI-PHISHING URL DETECTOR")
    print("  Бакалаврська робота — ФЕІ-45, Яремчук Н.Р., 2026")
    print("═" * 60)
    print("\n  [1/3] Побудова датасету та вилучення ознак...")

    X, y = build_dataset()
    print(f"       Датасет: {len(y)} URL ({(y==0).sum()} легітимних, {(y==1).sum()} фішингових)")
    print(f"       Ознак:   {X.shape[1]}")

    print("\n  [2/3] Навчання моделі Random Forest (100 дерев)...")
    clf, X_test, y_test, feature_names = train_model(X, y)
    print("       Модель навчена успішно.")

    evaluate_model(clf, X_test, y_test, feature_names)

    print("═" * 60)
    print("  [3/3] ДЕМОНСТРАЦІЯ КЛАСИФІКАЦІЇ URL")
    print("═" * 60)

    demo_urls = [
        # Легітимні
        "https://www.google.com",
        "https://github.com/anthropics/anthropic-sdk-python",
        "https://www.microsoft.com/en-us/security/blog",
        # Фішингові
        "http://paypal-secure-login.xyz/verify?user=victim&token=abc123",
        "http://192.168.1.1/admin/login.php",
        "http://amazon-account%20update.ml/signin?redirect=http%3A%2F%2Fevil.com",
        "http://microsoft-security-alert.pw/update?user=john&pass=enter",
        # Граничний випадок
        "http://login.microsoftonline.com.verify-account.support/auth",
    ]

    for url in demo_urls:
        classify_url(clf, feature_names, url)

    print("═" * 60)
    print("  Інтерактивний режим. Введіть URL для перевірки.")
    print("  (Для виходу натисніть Ctrl+C або введіть 'q')\n")

    while True:
        try:
            user_input = input("  > URL: ").strip()
            if user_input.lower() in ("q", "quit", "exit", ""):
                print("\n  Завершення роботи програми.")
                break
            classify_url(clf, feature_names, user_input)
        except (KeyboardInterrupt, EOFError):
            print("\n\n  Завершення роботи програми.")
            break


if __name__ == "__main__":
    main()

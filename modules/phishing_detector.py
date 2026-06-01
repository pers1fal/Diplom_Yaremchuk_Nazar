"""
Модуль 2: AI Phishing Detector
───────────────────────────────
Дворівнева система виявлення фішингу:
  Level 1 — структурний аналіз URL (Random Forest)
  Level 2 — NLP-аналіз тексту листа (TF-IDF + Logistic Regression)

Відповідає Розділу 3.2 роботи — «LLM та фішингові кампанії».
"""

import re
import numpy as np
from urllib.parse import urlparse
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import pandas as pd


# ─────────────────────────────────────────────────────────────────────────────
# ДАТАСЕТ
# ─────────────────────────────────────────────────────────────────────────────

LEGIT_URLS = [
    "https://www.google.com/search?q=cybersecurity",
    "https://github.com/torvalds/linux",
    "https://en.wikipedia.org/wiki/Artificial_intelligence",
    "https://docs.python.org/3/library/re.html",
    "https://www.microsoft.com/en-us/security",
    "https://www.cloudflare.com/learning/ddos",
    "https://arxiv.org/abs/2305.06972",
    "https://stackoverflow.com/questions/tagged/python",
    "https://pypi.org/project/scikit-learn",
    "https://www.ibm.com/security/data-breach",
    "https://www.cisco.com/c/en/us/products/security",
    "https://www.nist.gov/cybersecurity",
    "https://www.mozilla.org/en-US/firefox",
    "https://www.apple.com/privacy",
    "https://www.amazon.com/dp/B08N5WRWNW",
    "https://www.linkedin.com/in/example-user",
    "https://www.reddit.com/r/netsec",
    "https://www.crowdstrike.com/blog",
    "https://www.darktrace.com/en/solutions",
    "https://www.sans.org/reading-room",
] + [f"https://news.ycombinator.com/item?id={i}" for i in range(39000000, 39000015)]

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
] + [
    f"http://login-{b}-secure.xyz/verify?user=victim{i}"
    for i, b in enumerate(["chase", "wells", "citi", "hsbc", "barclays",
                            "ing", "ubs", "bnp", "db", "unicredit",
                            "santander", "lloyds", "natwest", "rbs", "monzo"])
]

# ─── NLP датасет (тексти листів) ─────────────────────────────────────────────
LEGIT_EMAILS = [
    "Hi team, please find attached the Q4 report for your review.",
    "Reminder: our weekly sync is scheduled for Thursday at 3 PM.",
    "Your order has been shipped. Tracking number: 1Z999AA10123456784",
    "Please review the pull request I submitted yesterday.",
    "The deployment to production is scheduled for this Friday.",
    "Meeting notes from yesterday are available in Confluence.",
    "New vulnerability disclosed in OpenSSL - patching scheduled.",
    "Your invoice is attached. Payment due in 30 days.",
    "Welcome to the team! Your onboarding guide is attached.",
    "The server maintenance window is confirmed for Sunday 2-4 AM.",
    "Your subscription has been renewed successfully.",
    "Please complete the security awareness training by Friday.",
    "Quarterly performance review documents are ready to sign.",
    "New employee handbook updated - please review changes.",
    "Your password expires in 14 days. Reset it at your convenience.",
]

PHISHING_EMAILS = [
    "URGENT: Your account has been compromised! Click here immediately to verify.",
    "Action required: Your PayPal account is suspended. Confirm your identity NOW.",
    "Congratulations! You have won $1,000,000. Claim your prize by clicking the link.",
    "Security alert: unusual sign-in detected. Verify your identity to avoid account closure.",
    "Your bank account will be closed in 24 hours unless you update your information.",
    "Dear customer, we detected suspicious activity. Click here to secure your account.",
    "IRS notice: you owe back taxes. Pay immediately to avoid legal action.",
    "Your Apple ID was used to sign in from Russia. Verify now or account will be locked.",
    "Netflix: your payment failed. Update your billing info to continue your subscription.",
    "FINAL WARNING: your Microsoft account will be deleted. Confirm ownership immediately.",
    "CEO request: wire $50,000 to this account urgently. Keep this confidential.",
    "You have a pending package. Provide your credit card to release delivery.",
    "Your computer has a virus! Call our tech support immediately at 1-800-SCAM.",
    "Exclusive offer: your account qualifies for a refund. Claim it by clicking below.",
    "HR Department: employee records need verification. Submit credentials immediately.",
]


# ─────────────────────────────────────────────────────────────────────────────
# КЛАС
# ─────────────────────────────────────────────────────────────────────────────

class PhishingDetector:
    """
    Дворівнева система виявлення фішингу.
    Рівень 1: Random Forest на структурних ознаках URL.
    Рівень 2: TF-IDF + Logistic Regression для аналізу тексту листа.
    """

    def __init__(self):
        # URL класифікатор
        self.url_clf   = RandomForestClassifier(
            n_estimators=150, max_depth=12,
            random_state=42, class_weight="balanced"
        )
        self.url_features: list[str] = []

        # Email класифікатор
        self.email_pipeline = Pipeline([
            ("tfidf", TfidfVectorizer(
                ngram_range=(1, 2),
                max_features=500,
                sublinear_tf=True,
            )),
            ("clf", LogisticRegression(max_iter=1000, C=1.0)),
        ])

        self._trained = False

    # ── Ознаки URL ───────────────────────────────────────────────────────

    @staticmethod
    def extract_url_features(url: str) -> dict:
        try:
            parsed = urlparse(url if url.startswith("http") else "http://" + url)
            host = parsed.netloc or ""
            path = parsed.path or ""
            query = parsed.query or ""
        except Exception:
            host, path, query = "", "", ""

        suspicious_tlds = {".xyz",".tk",".ml",".ga",".cf",".gq",
                           ".pw",".top",".click",".support"}
        phish_words = ["login","signin","verify","secure","account","update",
                       "confirm","banking","paypal","ebay","amazon","apple",
                       "microsoft","password","credential","suspended","alert",
                       "billing","invoice","recover","unlock","reactivate"]

        return {
            "url_length":           len(url),
            "hostname_length":      len(host),
            "path_length":          len(path),
            "num_dots":             url.count("."),
            "num_hyphens":          url.count("-"),
            "num_at":               url.count("@"),
            "num_percent":          url.count("%"),
            "num_slashes":          url.count("/"),
            "has_ip":               int(bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))),
            "is_https":             int(url.startswith("https")),
            "suspicious_tld":       int(any(host.endswith(t) for t in suspicious_tlds)),
            "num_phish_words":      sum(1 for w in phish_words if w in url.lower()),
            "subdomain_depth":      max(0, host.count(".") - 1),
            "longest_word":         max((len(w) for w in re.split(r"[\.\-_]", host) if w), default=0),
            "digits_in_host":       sum(c.isdigit() for c in host),
            "has_hex":              int(bool(re.search(r"%[0-9a-fA-F]{2}", url))),
            "has_double_enc":       int("%25" in url),
            "num_query_params":     len(query.split("&")) if query else 0,
            "url_entropy":          PhishingDetector._entropy(url),
            "host_entropy":         PhishingDetector._entropy(host),
        }

    @staticmethod
    def _entropy(s: str) -> float:
        if not s:
            return 0.0
        from collections import Counter
        import math
        counts = Counter(s)
        total  = len(s)
        return -sum((c/total) * math.log2(c/total) for c in counts.values())

    # ── Навчання ─────────────────────────────────────────────────────────

    def train(self):
        # URL модель
        rows, labels = [], []
        for url in LEGIT_URLS:
            rows.append(self.extract_url_features(url)); labels.append(0)
        for url in PHISHING_URLS:
            rows.append(self.extract_url_features(url)); labels.append(1)

        df = pd.DataFrame(rows)
        self.url_features = list(df.columns)
        X_tr, X_te, y_tr, y_te = train_test_split(
            df, labels, test_size=0.2, random_state=42, stratify=labels
        )
        self.url_clf.fit(X_tr, y_tr)
        url_acc = self.url_clf.score(X_te, y_te)

        # Email модель
        email_texts  = LEGIT_EMAILS + PHISHING_EMAILS
        email_labels = [0]*len(LEGIT_EMAILS) + [1]*len(PHISHING_EMAILS)
        X_tr2, X_te2, y_tr2, y_te2 = train_test_split(
            email_texts, email_labels,
            test_size=0.25, random_state=42, stratify=email_labels
        )
        self.email_pipeline.fit(X_tr2, y_tr2)
        email_acc = self.email_pipeline.score(X_te2, y_te2)

        self._trained = True
        print(f"  URL класифікатор навчено.   Точність: {url_acc:.2%}")
        print(f"  Email класифікатор навчено. Точність: {email_acc:.2%}")

    # ── Класифікація ─────────────────────────────────────────────────────

    def classify_url(self, url: str) -> dict:
        feats = self.extract_url_features(url)
        X = pd.DataFrame([[feats[f] for f in self.url_features]],
                         columns=self.url_features)
        pred  = self.url_clf.predict(X)[0]
        proba = self.url_clf.predict_proba(X)[0][pred]

        warnings = []
        if feats["has_ip"]:            warnings.append("IP-адреса замість домену")
        if not feats["is_https"]:      warnings.append("Відсутній HTTPS")
        if feats["suspicious_tld"]:    warnings.append("Підозрілий TLD")
        if feats["num_phish_words"]>0: warnings.append(f"{feats['num_phish_words']} фішингових слів")
        if feats["subdomain_depth"]>2: warnings.append("Глибока вкладеність субдоменів")
        if feats["has_hex"]:           warnings.append("Hex-кодування (обфускація)")
        if feats["num_at"]>0:          warnings.append("Символ '@' у URL")
        if feats["url_entropy"]>4.5:   warnings.append(f"Висока ентропія URL ({feats['url_entropy']:.2f})")

        return {
            "url":      url,
            "label":    "ФІШИНГОВИЙ" if pred == 1 else "ЛЕГІТИМНИЙ",
            "phishing": bool(pred),
            "confidence": float(proba),
            "warnings": warnings,
        }

    def classify_email(self, text: str) -> dict:
        pred  = self.email_pipeline.predict([text])[0]
        proba = self.email_pipeline.predict_proba([text])[0][pred]

        urgency_words = ["urgent","immediately","now","asap","suspended",
                         "locked","verify","confirm","click here","act now"]
        found = [w for w in urgency_words if w in text.lower()]

        return {
            "label":     "ФІШИНГОВИЙ" if pred == 1 else "ЛЕГІТИМНИЙ",
            "phishing":  bool(pred),
            "confidence": float(proba),
            "urgency_triggers": found,
        }

    # ── Демо ─────────────────────────────────────────────────────────────

    def run_demo(self) -> dict:
        demo_urls = [
            ("https://www.google.com",                             False),
            ("https://github.com/anthropics/anthropic-sdk-python", False),
            ("http://paypal-secure-login.xyz/verify?user=victim",  True),
            ("http://192.168.1.1/admin/login.php",                 True),
            ("http://amazon-account-update.ml/signin",             True),
            ("https://www.crowdstrike.com/blog",                   False),
        ]
        demo_emails = [
            ("Hi team, please find the Q4 report attached for review.", False),
            ("URGENT: Your account is suspended! Verify immediately or lose access.", True),
            ("CEO request: wire $50,000 urgently. Keep confidential.", True),
            ("Your pull request has been approved. Merge when ready.", False),
        ]

        print("  Класифікація URL:")
        url_results = []
        for url, is_real_phish in demo_urls:
            r = self.classify_url(url)
            icon = "🔴" if r["phishing"] else "🟢"
            print(f"  {icon} [{r['label']:12s}] {r['confidence']:.0%}  {url[:60]}")
            url_results.append({**r, "ground_truth": is_real_phish})

        print("\n  Класифікація Email:")
        email_results = []
        for text, is_real_phish in demo_emails:
            r = self.classify_email(text)
            icon = "🔴" if r["phishing"] else "🟢"
            print(f"  {icon} [{r['label']:12s}] {r['confidence']:.0%}  {text[:60]}...")
            email_results.append({**r, "text": text, "ground_truth": is_real_phish})

        return {"url_results": url_results, "email_results": email_results}

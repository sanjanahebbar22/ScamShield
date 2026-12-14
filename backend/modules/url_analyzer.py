
import re
from urllib.parse import urlparse

SHORTENED_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly"
}

SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "update",
    "secure",
    "banking",
    "account",
    "password",
    "wallet",
    "free"
]


def analyze_url(url):

    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL cannot be empty.")

    url = url.strip()

    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url

    parsed = urlparse(url)
    domain = (parsed.hostname or "").lower()

    if not domain or "." not in domain:
        raise ValueError("Please enter a valid URL.")

    indicators = []
    score = 5

    if parsed.scheme != "https":
        indicators.append("No HTTPS encryption")
        score += 20

    if domain in SHORTENED_DOMAINS:
        indicators.append("URL shortener detected")
        score += 20

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        indicators.append("IP address used as domain")
        score += 25

    if "@" in url:
        indicators.append("Suspicious @ symbol")
        score += 25

    if domain.count("-") >= 2:
        indicators.append("Multiple hyphens in domain")
        score += 15

    if len(url) > 100:
        indicators.append("Unusually long URL")
        score += 10

    for word in SUSPICIOUS_WORDS:
        if word in domain:
            indicators.append("Suspicious domain keyword: " + word)
            score += 10

    score = min(score, 100)

    if score <= 30:
        classification = "SAFE"
    elif score <= 70:
        classification = "SUSPICIOUS"
    else:
        classification = "HIGH_RISK"

    return {
        "module": "URL",
        "url": url,
        "domain": domain,
        "risk_score": score,
        "classification": classification,
        "detected_indicators": indicators,
        "explanation": (
            "Potentially suspicious URL indicators detected."
            if indicators
            else "No configured URL warning indicators detected."
        )
    }

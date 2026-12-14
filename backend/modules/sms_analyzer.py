
import re

# Scam-related patterns for initial SMS detection

SCAM_PATTERNS = {
    "urgency": [
        r"act immediately",
        r"urgent action",
        r"account.*blocked",
        r"account.*suspended",
        r"within \d+ hours",
        r"immediately verify"
    ],

    "financial_fraud": [
        r"transfer money",
        r"send money",
        r"verification fee",
        r"claim your prize",
        r"you have won",
        r"lottery winner"
    ],

    "credential_theft": [
        r"share your otp",
        r"send your otp",
        r"reveal your password",
        r"share your pin",
        r"verify your bank details"
    ],

    "impersonation": [
        r"cybercrime officer",
        r"police department",
        r"government officer",
        r"your account is under investigation"
    ],

    "suspicious_links": [
        r"https?://",
        r"bit\.ly/",
        r"tinyurl\.com/"
    ]
}


def analyze_sms(message):

    if not isinstance(message, str) or not message.strip():
        raise ValueError("SMS message cannot be empty.")

    text = message.lower()

    indicators = []
    score = 5

    weights = {
        "urgency": 15,
        "financial_fraud": 25,
        "credential_theft": 35,
        "impersonation": 30,
        "suspicious_links": 15
    }

    for category, patterns in SCAM_PATTERNS.items():

        for pattern in patterns:

            if re.search(pattern, text):

                if category not in indicators:
                    indicators.append(category)
                    score += weights[category]

                break

    # Multiple independent warning categories increase risk.
    if len(indicators) >= 3:
        score += 10

    score = min(score, 100)

    if score <= 30:
        classification = "SAFE"

    elif score <= 70:
        classification = "SUSPICIOUS"

    else:
        classification = "HIGH_RISK"

    return {
        "module": "SMS",
        "risk_score": score,
        "classification": classification,
        "detected_indicators": indicators,
        "explanation": (
            "Potential scam indicators detected: "
            + ", ".join(indicators)
            if indicators
            else "No configured scam indicators detected."
        )
    }

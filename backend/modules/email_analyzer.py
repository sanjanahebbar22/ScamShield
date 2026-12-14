
import re
from email.utils import parseaddr


EMAIL_PATTERNS = {
    "urgency": [
        r"immediately",
        r"within\s+\d+\s+(?:minutes?|hours?|days?)",
        r"urgent action",
        r"final warning",
        r"account.{0,40}(?:blocked|suspended|closed)",
        r"permanently blocked",
        r"failure to comply",
        r"act now",
        r"complete verification",
        r"limited time"
    ],

    "credential_theft": [
        r"share your password",
        r"confirm your password",
        r"share your otp",
        r"verify your credentials",
        r"enter your bank details",
        r"upi\s*pin",
        r"atm\s*pin",
        r"one.time password",
        r"requires your.{0,30}(?:otp|pin|password)",
        r"(?:provide|share|enter|submit).{0,40}(?:otp|pin|password)",
        r"internet banking password",
        r"login credentials",
        r"banking credentials"
    ],

    "sensitive_information": [
        r"account number",
        r"debit card details",
        r"credit card details",
        r"bank details",
        r"personal information",
        r"financial information",
        r"card number",
        r"cvv"
    ],

    "financial_fraud": [
        r"transfer money",
        r"claim your prize",
        r"processing fee",
        r"send your bank details",
        r"security deposit",
        r"refund your payment",
        r"refund.{0,40}(?:cancelled|canceled)",
        r"eligible for a refund",
        r"payment verification"
    ],

    "impersonation": [
        r"bank security (?:team|department)",
        r"government department",
        r"cybercrime officer",
        r"account verification team",
        r"security department",
        r"payment executive",
        r"bank representative"
    ],

    "remote_access": [
        r"remote support application",
        r"share your screen",
        r"remote access",
        r"install.{0,40}(?:remote|support) application",
        r"screen sharing",
        r"remote control application"
    ],

    "secrecy_or_pressure": [
        r"do not contact your bank",
        r"do not contact anyone",
        r"do not inform anyone",
        r"keep this information confidential",
        r"keep.{0,40}confidential",
        r"do not tell anyone"
    ]
}


def analyze_email(sender, subject, body):

    if not all(
        isinstance(value, str)
        for value in [sender, subject, body]
    ):
        raise ValueError("Email fields must contain text.")

    if not sender.strip() or not subject.strip() or not body.strip():
        raise ValueError(
            "Sender, subject and body are required."
        )

    indicators = []
    score = 5

    # Validate sender email
    _, sender_address = parseaddr(sender)

    if not re.fullmatch(
        r"[^@\s]+@[^@\s]+\.[^@\s]+",
        sender_address
    ):
        indicators.append("Invalid sender email format")
        score += 20

    content = (subject + " " + body).lower()

    # Risk weights
    weights = {
        "urgency": 20,
        "credential_theft": 40,
        "sensitive_information": 25,
        "financial_fraud": 30,
        "impersonation": 20,
        "remote_access": 30,
        "secrecy_or_pressure": 20
    }

    # Detect phishing indicators
    for category, patterns in EMAIL_PATTERNS.items():

        if any(
            re.search(pattern, content, re.IGNORECASE)
            for pattern in patterns
        ):
            indicators.append(
                category.replace("_", " ").title()
            )
            score += weights[category]

    # Detect links
    links = re.findall(
        r"https?://[^\s<>\"']+",
        body,
        re.IGNORECASE
    )

    if links:
        indicators.append("Contains external links")
        score += 10

    # Limit risk score
    score = min(score, 100)

    # Classification
    if score <= 30:
        classification = "SAFE"

    elif score <= 70:
        classification = "SUSPICIOUS"

    else:
        classification = "HIGH_RISK"

    # Explanation
    if classification == "HIGH_RISK":
        explanation = (
            "Multiple serious phishing indicators detected. "
            "This email may attempt to steal credentials, "
            "financial information or gain unauthorized access."
        )

    elif classification == "SUSPICIOUS":
        explanation = (
            "Potential phishing indicators detected. "
            "Verify the sender before taking any action."
        )

    else:
        explanation = (
            "No configured email warning indicators detected. "
            "This does not guarantee that the email is safe."
        )

    return {
        "module": "EMAIL",
        "sender": sender,
        "subject": subject,
        "risk_score": score,
        "classification": classification,
        "detected_indicators": indicators,
        "links_found": links,
        "explanation": explanation
    }

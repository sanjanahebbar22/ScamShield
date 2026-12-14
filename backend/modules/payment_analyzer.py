
import re

PAYMENT_PATTERNS = {
    "urgent_transfer": [
        r"transfer.*immediately",
        r"send money.*urgent",
        r"pay immediately",
        r"limited time.*payment",
        r"payment immediately",
        r"within\s+\d+\s+(?:minutes?|hours?)",
        r"complete.*immediately",
        r"act now",
        r"pay.*(?:today|now)"
    ],

    "otp_fraud": [
        r"share.*otp",
        r"tell.*otp",
        r"send.*otp",
        r"upi\s*pin",
        r"atm\s*pin",
        r"share.*password",
        r"debit card details",
        r"one.time password"
    ],

    "impersonation": [
        r"police officer",
        r"cybercrime department",
        r"government official",
        r"customs officer",
        r"bank officer",
        r"payment security department",
        r"bank representative"
    ],

    "advance_fee": [
        r"processing fee",
        r"verification fee",
        r"pay.*to receive",
        r"deposit.*to unlock",
        r"registration fee",
        r"pay.*registration",
        r"upfront fee",
        r"security deposit"
    ],

    "remote_access": [
        r"install.*screen sharing",
        r"anydesk",
        r"remote access",
        r"screen sharing app",
        r"remote support application",
        r"share your screen",
        r"remote support"
    ],

    "fake_reward": [
        r"won.*cashback",
        r"cashback.*offer",
        r"claim your reward",
        r"claim.*prize",
        r"won.*reward",
        r"eligible for.*cashback",
        r"congratulations.*won",
        r"reward.*claim"
    ],

    "fake_job_payment": [
        r"work.from.home job",
        r"job registration",
        r"registration fee.*job",
        r"selected for.*job",
        r"job offer.*cancelled",
        r"job offer.*canceled",
        r"pay.*to confirm.*job",
        r"limited vacancies"
    ],

    "refund_fraud": [
        r"refund.*pending",
        r"receive.*refund",
        r"refund.*cancelled",
        r"refund.*canceled",
        r"refund.*verification",
        r"share.*upi"
    ]
}


def analyze_payment(payment_text):

    if not isinstance(payment_text, str) or not payment_text.strip():
        raise ValueError("Payment information cannot be empty.")

    text = payment_text.lower()

    indicators = []
    score = 5

    weights = {
        "urgent_transfer": 20,
        "otp_fraud": 35,
        "impersonation": 30,
        "advance_fee": 30,
        "remote_access": 30,
        "fake_reward": 25,
        "fake_job_payment": 25,
        "refund_fraud": 30
    }

    # Detect payment fraud patterns
    for category, patterns in PAYMENT_PATTERNS.items():

        if any(re.search(pattern, text) for pattern in patterns):
            indicators.append(category.replace("_", " ").title())
            score += weights[category]

    # Detect digital payment references
    if re.search(r"\bupi\b|\bpaytm\b|\bgpay\b|\bphonepe\b", text):
        indicators.append("Digital payment reference")
        score += 5

    score = min(score, 100)

    # Classification
    if score <= 30:
        classification = "SAFE"
    elif score <= 70:
        classification = "SUSPICIOUS"
    else:
        classification = "HIGH_RISK"

    if classification == "HIGH_RISK":
        explanation = (
            "Multiple serious payment fraud indicators detected. "
            "This transaction may involve credential theft, "
            "financial fraud or unauthorized access."
        )
    elif classification == "SUSPICIOUS":
        explanation = (
            "Potential payment fraud indicators detected. "
            "Verify the payment request before proceeding."
        )
    else:
        explanation = (
            "No configured payment fraud indicators detected. "
            "This does not guarantee that the transaction is safe."
        )

    return {
        "module": "PAYMENT",
        "risk_score": score,
        "classification": classification,
        "detected_indicators": indicators,
        "explanation": explanation
    }

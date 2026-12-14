
import re

CALL_PATTERNS = {
    "authority_impersonation": [
        r"cybercrime department",
        r"police officer",
        r"customs officer",
        r"government official",
        r"investigation officer",
        r"court order",
        r"bank security department",
        r"calling from your bank",
        r"calling from the bank",
        r"official from the bank"
    ],

    "threats_and_intimidation": [
        r"arrest warrant",
        r"you will be arrested",
        r"illegal money laundering",
        r"criminal case",
        r"legal action against you",
        r"account will be permanently suspended",
        r"account has been blocked",
        r"account is blocked",
        r"account will be closed",
        r"fail to provide.*immediately",
        r"otherwise.*cancelled"
    ],

    "financial_extortion": [
        r"transfer.*money",
        r"verification account",
        r"pay.*to avoid arrest",
        r"prove your innocence",
        r"verification fee",
        r"processing fee",
        r"pay.*to claim",
        r"pay.*to receive",
        r"complete the payment",
        r"deposit.*to receive",
        r"send.*money"
    ],

    "secrecy_and_control": [
        r"do not disconnect",
        r"stay on video call",
        r"do not tell anyone",
        r"do not contact your family",
        r"keep this confidential",
        r"do not disconnect the call",
        r"do not hang up"
    ],

    "identity_theft": [
        r"aadhaar number",
        r"share your otp",
        r"otp received on your mobile",
        r"provide.*otp",
        r"confirm.*otp",
        r"tell.*otp",
        r"bank account details",
        r"account number",
        r"share your password",
        r"personal details",
        r"bank details",
        r"upi pin",
        r"atm pin"
    ],

    "fake_prize_or_reward": [
        r"you have won",
        r"you.ve won",
        r"congratulations.*won",
        r"claim your prize",
        r"claim your reward",
        r"lottery prize",
        r"prize money",
        r"cashback.*claim",
        r"reward.*processing fee"
    ],

    "urgency_and_pressure": [
        r"immediately",
        r"urgent",
        r"right now",
        r"without delay",
        r"within \d+ minutes?",
        r"within \d+ hours?",
        r"today",
        r"do not disconnect",
        r"otherwise.*cancelled"
    ]
}


def analyze_call(transcript):

    if not isinstance(transcript, str) or not transcript.strip():
        raise ValueError("Call transcript cannot be empty.")

    text = transcript.lower()

    indicators = []
    score = 5

    weights = {
        "authority_impersonation": 20,
        "threats_and_intimidation": 30,
        "financial_extortion": 30,
        "secrecy_and_control": 25,
        "identity_theft": 35,
        "fake_prize_or_reward": 25,
        "urgency_and_pressure": 10
    }

    for category, patterns in CALL_PATTERNS.items():

        for pattern in patterns:

            if re.search(pattern, text):
                indicators.append(category)
                score += weights[category]
                break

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
        "module": "CALL_TRANSCRIPT",
        "risk_score": score,
        "classification": classification,
        "detected_indicators": indicators,
        "explanation": (
            "Potential call-based scam indicators detected."
            if indicators
            else "No configured call scam indicators detected."
        )
    }

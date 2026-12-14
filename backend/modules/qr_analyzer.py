
import re
import cv2
import numpy as np
from urllib.parse import urlparse, parse_qs


def decode_qr_image(image_path):
    """
    Decode an uploaded QR image using OpenCV.
    """

    image = cv2.imread(str(image_path))

    if image is None:
        raise ValueError("Unable to read uploaded QR image.")

    detector = cv2.QRCodeDetector()

    decoded_text, points, _ = detector.detectAndDecode(image)

    if not decoded_text:
        raise ValueError("No readable QR code found in this image.")

    return decoded_text


def identify_qr_content(content):

    text = content.strip()

    if text.lower().startswith(("http://", "https://")):
        return "WEBSITE_URL"

    if text.lower().startswith("upi://pay"):
        return "UPI_PAYMENT"

    if text.upper().startswith("WIFI:"):
        return "WIFI_CREDENTIALS"

    if text.upper().startswith("BEGIN:VCARD"):
        return "CONTACT_INFORMATION"

    if text.lower().startswith("mailto:"):
        return "EMAIL_ADDRESS"

    if text.lower().startswith("tel:"):
        return "PHONE_NUMBER"

    return "PLAIN_TEXT"


def analyze_qr(payload):

    if not isinstance(payload, str) or not payload.strip():
        raise ValueError("QR content cannot be empty.")

    content = payload.strip()
    content_type = identify_qr_content(content)
    text = content.lower()

    indicators = []
    score = 5
    details = {}

    if content_type == "WEBSITE_URL":

        parsed = urlparse(content)
        domain = parsed.hostname or ""

        details["url"] = content
        details["domain"] = domain

        if parsed.scheme != "https":
            indicators.append("Unencrypted website connection")
            score += 20

        if not domain or "." not in domain:
            indicators.append("Invalid website destination")
            score += 30

        if domain in {"bit.ly", "tinyurl.com", "t.co", "cutt.ly"}:
            indicators.append("Shortened website link")
            score += 20

        suspicious_words = [
            "verify-account",
            "claim-prize",
            "free-reward",
            "bank-login",
            "password-reset"
        ]

        for word in suspicious_words:
            if word in text:
                indicators.append("Suspicious URL keyword: " + word)
                score += 15

    elif content_type == "UPI_PAYMENT":

        parsed = urlparse(content)
        params = parse_qs(parsed.query)

        details["upi_id"] = params.get("pa", [""])[0]
        details["payee_name"] = params.get("pn", [""])[0]
        details["amount"] = params.get("am", ["Not specified"])[0]
        details["currency"] = params.get("cu", ["INR"])[0]

        if not details["upi_id"]:
            indicators.append("Missing UPI payment address")
            score += 30

    elif content_type == "WIFI_CREDENTIALS":

        ssid = re.search(r"SSID:([^;]*)", content, re.I)
        security = re.search(r"T:([^;]*)", content, re.I)

        details["network_name"] = ssid.group(1) if ssid else "Unknown"
        details["security_type"] = security.group(1) if security else "Unknown"

        # Do not display the decoded Wi-Fi password in the report.

    elif content_type == "CONTACT_INFORMATION":

        name = re.search(
            r"FN:(.*)",
            content,
            re.I
        )

        details["contact_name"] = name.group(1).strip() if name else "Not specified"

    # Check suspicious instructions in decoded content.
    patterns = {
        "credential_theft": [
            r"share your otp",
            r"enter your password",
            r"share your pin",
            r"verify your bank details"
        ],
        "payment_fraud": [
            r"pay immediately",
            r"send money",
            r"verification fee",
            r"transfer money"
        ],
        "impersonation": [
            r"cybercrime officer",
            r"police department",
            r"government official"
        ]
    }

    weights = {
        "credential_theft": 35,
        "payment_fraud": 25,
        "impersonation": 30
    }

    for category, expressions in patterns.items():

        if any(re.search(pattern, text) for pattern in expressions):
            indicators.append(category)
            score += weights[category]

    score = min(score, 100)

    if score <= 30:
        classification = "SAFE"
    elif score <= 70:
        classification = "SUSPICIOUS"
    else:
        classification = "HIGH_RISK"

    return {
        "module": "QR_CODE",
        "content_type": content_type,
        "decoded_content": content,
        "details": details,
        "risk_score": score,
        "classification": classification,
        "detected_indicators": indicators,
        "explanation": (
            "Potentially suspicious QR content detected."
            if indicators
            else "No configured QR warning indicators detected. "
                 "This does not guarantee safety."
        )
    }

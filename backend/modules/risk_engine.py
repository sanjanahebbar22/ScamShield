
def assess_risk(analysis_result):

    if not isinstance(analysis_result, dict):
        raise ValueError("Invalid analysis result.")

    required_fields = [
        "module",
        "risk_score",
        "classification",
        "detected_indicators"
    ]

    for field in required_fields:
        if field not in analysis_result:
            raise ValueError(f"Missing field: {field}")

    try:
        score = int(analysis_result["risk_score"])
    except (ValueError, TypeError):
        raise ValueError("Risk score must be a number.")

    if not 0 <= score <= 100:
        raise ValueError("Risk score must be between 0 and 100.")

    indicators = analysis_result["detected_indicators"]

    if not isinstance(indicators, list):
        raise ValueError("Detected indicators must be a list.")

    # Normalize the score to the required 1-100 range.
    score = max(1, score)

    if score <= 30:
        classification = "SAFE"
        level = "LOW"

    elif score <= 70:
        classification = "SUSPICIOUS"
        level = "MEDIUM"

    else:
        classification = "HIGH_RISK"
        level = "HIGH"

    if indicators:
        explanation = (
            "Risk assessment identified the following warning indicators: "
            + ", ".join(indicators)
        )
    else:
        explanation = (
            "No configured warning indicators were identified. "
            "This does not guarantee that the content is safe."
        )

    return {
        "module": analysis_result["module"],
        "risk_score": score,
        "classification": classification,
        "risk_level": level,
        "detected_indicators": indicators,
        "explanation": explanation
    }

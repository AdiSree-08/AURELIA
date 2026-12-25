
import re


def analyze_email(email_text):
    """
    Analyze email content for potentially suspicious indicators.

    Parameters:
        email_text (str): Email content supplied for analysis.

    Returns:
        dict: Analysis results and detected indicators.
    """

    # Convert text to lowercase for consistent matching
    text = email_text.lower()

    # Store detected indicators
    indicators = []

    # -------------------------------------
    # 1. URGENCY-BASED LANGUAGE
    # -------------------------------------

    urgency_words = [
        "immediately",
        "urgent",
        "act now",
        "account suspended",
        "within 24 hours",
        "limited time"
    ]

    for word in urgency_words:
        if word in text or (
    word == "account suspended"
    and "account has been suspended" in text
):
            indicators.append({
                "category": "Urgency",
                "indicator": f"Urgency-related phrase detected: '{word}'",
                "severity": "Medium"
            })

    # -------------------------------------
    # 2. SENSITIVE INFORMATION REQUESTS
    # -------------------------------------

    sensitive_words = [
        "password",
        "otp",
        "bank details",
        "credit card",
        "login credentials",
        "verification code"
    ]

    for word in sensitive_words:
        if word in text:
            indicators.append({
                "category": "Sensitive Information",
                "indicator": f"Sensitive information reference: '{word}'",
                "severity": "High"
            })

    # -------------------------------------
    # 3. LINK DETECTION
    # -------------------------------------

    urls = re.findall(
        r"https?://[^\s]+|www\.[^\s]+",
        email_text,
        flags=re.IGNORECASE
    )

    if urls:
        indicators.append({
            "category": "Links",
            "indicator": f"{len(urls)} link(s) found in the message.",
            "severity": "Medium"
        })

    # -------------------------------------
    # 4. FINAL RESULT
    # -------------------------------------

    if any(item["severity"] == "High" for item in indicators):
        risk = "High"

    elif indicators:
        risk = "Medium"

    else:
        risk = "Low"

    return {
        "risk": risk,
        "total_indicators": len(indicators),
        "indicators": indicators
    }

import re
from urllib.parse import urlparse

# Legitimate brand names that phishing sites often impersonate
BRAND_KEYWORDS = [
    "paypal", "amazon", "apple", "google", "microsoft",
    "facebook", "netflix", "instagram", "ebay", "bank",
    "secure", "login", "verify", "update", "account",
    "icloud", "whatsapp", "steam", "wellsfargo", "chase"
]

# Common lookalike character substitutions used in phishing
LOOKALIKE_PATTERNS = {
    "0": "o", "1": "l", "3": "e", "4": "a",
    "5": "s", "6": "g", "7": "t", "@": "a"
}


def normalize(domain: str) -> str:
    """Replace lookalike characters with their real equivalents."""
    for fake, real in LOOKALIKE_PATTERNS.items():
        domain = domain.replace(fake, real)
    return domain


def check_suspicious_domain(url: str) -> dict:
    """
    Detects lookalike or suspicious domains that impersonate known brands.
    Example: paypa1.com → paypal.com
    """
    hostname = urlparse(url).hostname or ""
    hostname = hostname.lower().replace("www.", "")

    # Check for multiple hyphens (common in phishing like secure-paypal-login.com)
    hyphen_count = hostname.count("-")
    if hyphen_count >= 2:
        return {
            "check": "Suspicious Domain",
            "status": "SUSPICIOUS",
            "message": f"Domain '{hostname}' has multiple hyphens — common in phishing URLs."
        }

    # Normalize and check for brand keyword abuse
    normalized = normalize(hostname.split(".")[0])  # check only the main domain part
    for brand in BRAND_KEYWORDS:
        if brand in normalized and brand + ".com" != hostname and brand + ".org" != hostname:
            return {
                "check": "Suspicious Domain",
                "status": "SUSPICIOUS",
                "message": f"Domain '{hostname}' appears to impersonate '{brand}'."
            }

    return {
        "check": "Suspicious Domain",
        "status": "OK",
        "message": "Domain does not appear suspicious."
    }

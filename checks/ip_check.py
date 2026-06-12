import re
from urllib.parse import urlparse


def check_ip_url(url: str) -> dict:
    """
    Detects if a URL uses a raw IP address instead of a domain name.
    Returns a result dict with status and message.
    """
    hostname = urlparse(url).hostname or ""

    # Match IPv4 addresses
    ipv4_pattern = re.compile(
        r"^(\d{1,3}\.){3}\d{1,3}$"
    )

    if ipv4_pattern.match(hostname):
        return {
            "check": "IP-Based URL",
            "status": "SUSPICIOUS",
            "message": f"URL uses a raw IP address ({hostname}) instead of a domain name."
        }

    return {
        "check": "IP-Based URL",
        "status": "OK",
        "message": "No raw IP address detected."
    }

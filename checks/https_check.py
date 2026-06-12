from urllib.parse import urlparse


def check_https(url: str) -> dict:
    """
    Checks whether the URL uses HTTPS or HTTP.
    HTTP-only URLs are considered suspicious.
    """
    scheme = urlparse(url).scheme.lower()

    if scheme == "https":
        return {
            "check": "HTTPS",
            "status": "OK",
            "message": "URL uses HTTPS (secure connection)."
        }
    elif scheme == "http":
        return {
            "check": "HTTPS",
            "status": "SUSPICIOUS",
            "message": "URL uses HTTP instead of HTTPS (not secure)."
        }
    else:
        return {
            "check": "HTTPS",
            "status": "SUSPICIOUS",
            "message": f"Unknown or missing URL scheme: '{scheme}'."
        }

from urllib.parse import urlparse

# Common URL shortener domains
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "short.io", "rebrand.ly", "buff.ly", "is.gd", "su.pr",
    "tiny.cc", "lnkd.in", "db.tt", "qr.ae", "adf.ly",
    "bitly.com", "cutt.ly", "shorturl.at", "bl.ink"
}


def check_url_shortener(url: str) -> dict:
    """
    Detects if the URL uses a known URL shortening service.
    Shortened URLs can hide malicious destinations.
    """
    hostname = urlparse(url).hostname or ""
    hostname = hostname.lower().replace("www.", "")

    if hostname in SHORTENER_DOMAINS:
        return {
            "check": "URL Shortener",
            "status": "SUSPICIOUS",
            "message": f"URL uses a known shortener service ({hostname})."
        }

    return {
        "check": "URL Shortener",
        "status": "OK",
        "message": "No URL shortener detected."
    }

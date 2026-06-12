import os
from urllib.parse import urlparse

# Path to the blacklist file relative to this module
BLACKLIST_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "blacklist.txt")


def load_blacklist() -> set:
    """Loads the blacklist from the local text file into a set."""
    try:
        with open(BLACKLIST_PATH, "r") as f:
            return {line.strip().lower() for line in f if line.strip()}
    except FileNotFoundError:
        return set()


def check_blacklist(url: str) -> dict:
    """
    Checks the URL's domain against a local blacklist of known phishing domains.
    """
    hostname = urlparse(url).hostname or ""
    hostname = hostname.lower().replace("www.", "")

    blacklist = load_blacklist()

    if hostname in blacklist:
        return {
            "check": "Blacklist",
            "status": "DANGEROUS",
            "message": f"Domain '{hostname}' is on the known phishing blacklist."
        }

    return {
        "check": "Blacklist",
        "status": "OK",
        "message": "Domain not found in blacklist."
    }

MAX_URL_LENGTH = 75


def check_url_length(url: str) -> dict:
    """
    Flags URLs that are abnormally long (over 75 characters).
    Long URLs are a common phishing indicator.
    """
    length = len(url)

    if length > MAX_URL_LENGTH:
        return {
            "check": "URL Length",
            "status": "SUSPICIOUS",
            "message": f"URL is {length} characters long (threshold: {MAX_URL_LENGTH})."
        }

    return {
        "check": "URL Length",
        "status": "OK",
        "message": f"URL length is normal ({length} characters)."
    }

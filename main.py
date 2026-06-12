import argparse
import sys
from urllib.parse import urlparse

from colorama import init, Fore, Style

from checks.ip_check import check_ip_url
from checks.length_check import check_url_length
from checks.https_check import check_https
from checks.shortener_check import check_url_shortener
from checks.blacklist_check import check_blacklist
from checks.domain_check import check_suspicious_domain

# Initialize colorama for cross-platform color support
init(autoreset=True)


# ── Helpers ──────────────────────────────────────────────────────────────────

def is_valid_url(url: str) -> bool:
    """Returns True if the URL has a valid scheme and netloc."""
    try:
        parsed = urlparse(url)
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


def colorize_status(status: str) -> str:
    """Returns a color-coded status string."""
    colors = {
        "OK":         Fore.GREEN  + "[✓]",
        "SUSPICIOUS": Fore.YELLOW + "[!]",
        "DANGEROUS":  Fore.RED    + "[✗]",
    }
    return colors.get(status, Fore.WHITE + "[?]")


def print_result(result: dict) -> None:
    """Prints a single check result in a formatted, color-coded line."""
    icon   = colorize_status(result["status"])
    check  = result["check"].ljust(20)
    status = result["status"].ljust(10)

    if result["status"] == "OK":
        status_colored = Fore.GREEN + status
    elif result["status"] == "SUSPICIOUS":
        status_colored = Fore.YELLOW + status
    else:
        status_colored = Fore.RED + status

    print(f"  {icon} {Style.BRIGHT}{check}{Style.RESET_ALL}  →  "
          f"{status_colored}{Style.RESET_ALL}  {result['message']}")


def calculate_verdict(results: list) -> str:
    """
    Derives the final verdict from all check results.
      - Any DANGEROUS  → Dangerous
      - 2+ SUSPICIOUS  → Dangerous
      - 1  SUSPICIOUS  → Suspicious
      - All OK         → Safe
    """
    statuses = [r["status"] for r in results]
    dangerous_count  = statuses.count("DANGEROUS")
    suspicious_count = statuses.count("SUSPICIOUS")

    if dangerous_count > 0 or suspicious_count >= 2:
        return "DANGEROUS"
    if suspicious_count == 1:
        return "SUSPICIOUS"
    return "SAFE"


def print_verdict(verdict: str) -> None:
    """Prints the final verdict banner."""
    print()
    print("─" * 55)
    if verdict == "SAFE":
        color = Fore.GREEN
        icon  = "✓"
    elif verdict == "SUSPICIOUS":
        color = Fore.YELLOW
        icon  = "⚠"
    else:
        color = Fore.RED
        icon  = "✗"

    print(f"  {color}{Style.BRIGHT}Final Verdict:  [{icon}] {verdict}{Style.RESET_ALL}")
    print("─" * 55)


# ── Main ─────────────────────────────────────────────────────────────────────

def analyze_url(url: str) -> None:
    """Runs all checks against the given URL and prints the report."""
    print()
    print(f"  {Style.BRIGHT}Analyzing:{Style.RESET_ALL} {url}")
    print("─" * 55)

    # Run every check
    checks = [
        check_ip_url(url),
        check_url_length(url),
        check_https(url),
        check_url_shortener(url),
        check_blacklist(url),
        check_suspicious_domain(url),
    ]

    for result in checks:
        print_result(result)

    verdict = calculate_verdict(checks)
    print_verdict(verdict)
    print()


def main():
    parser = argparse.ArgumentParser(
        prog="phishing-detector",
        description="Analyzes a URL for common phishing indicators."
    )
    parser.add_argument(
        "--url", "-u",
        required=True,
        help="The URL to analyze (e.g. https://example.com)"
    )
    args = parser.parse_args()
    url  = args.url.strip()

    # Validate the URL before running checks
    if not is_valid_url(url):
        print(Fore.RED + f"\n  [✗] Error: '{url}' is not a valid URL.")
        print(      "      Please provide a URL starting with http:// or https://\n")
        sys.exit(1)

    analyze_url(url)


if __name__ == "__main__":
    main()

"""
username_checker.py

Checks whether a given username exists across multiple public platforms,
using each platform's public profile URL or public API. Useful for
investigative workflows where an analyst has a username (e.g. from an
abuse report, a leaked dataset, or a threat actor alias) and wants a
quick footprint of where else that handle appears publicly.

ETHICAL USE NOTE:
This tool only checks whether a PUBLIC profile page exists for a given
username -- the same information anyone could find by manually visiting
each site. It does not scrape private data, bypass authentication, or
access anything not already public. Use responsibly: this kind of tool
is legitimate for security investigations, fraud/abuse research, and
brand protection, but should never be used to harass, stalk, or dox
individuals.

Run: python username_checker.py <username>
"""

import sys
import time
import argparse
import requests
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor, as_completed


@dataclass
class PlatformCheck:
    name: str
    url_template: str          # {} is replaced with the username
    method: str = "profile"    # "profile" (check HTTP status of a page) or "api" (check a JSON API)
    not_found_status: int = 404


# A small set of platforms to check via public profile pages.
# Easy to extend: add a new PlatformCheck entry.
PLATFORMS = [
    PlatformCheck("GitHub", "https://api.github.com/users/{}", method="api"),
    PlatformCheck("Reddit", "https://www.reddit.com/user/{}/about.json", method="api"),
    PlatformCheck("Twitter/X", "https://x.com/{}", method="profile"),
    PlatformCheck("Instagram", "https://www.instagram.com/{}/", method="profile"),
    PlatformCheck("GitLab", "https://gitlab.com/{}", method="profile"),
    PlatformCheck("HackerNews", "https://news.ycombinator.com/user?id={}", method="profile"),
]

HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; username-osint-checker/1.0; +https://github.com/)"
}
TIMEOUT_SECONDS = 8


def check_platform(platform: PlatformCheck, username: str) -> dict:
    """Check a single platform for the given username. Returns a result dict."""
    url = platform.url_template.format(username)
    result = {"platform": platform.name, "url": url, "status": "unknown", "http_status": None}

    try:
        resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT_SECONDS, allow_redirects=True)
        result["http_status"] = resp.status_code

        if platform.method == "api":
            # For API-based checks, a 200 with valid JSON generally means "found"
            if resp.status_code == 200:
                result["status"] = "found"
            elif resp.status_code == platform.not_found_status:
                result["status"] = "not_found"
            else:
                result["status"] = f"unclear (HTTP {resp.status_code})"
        else:
            # For profile-page checks, a 200 usually means the page exists.
            # Note: some sites return 200 for a generic "not found" page (soft-404s),
            # so profile-based results should be treated as indicative, not certain.
            if resp.status_code == 200:
                result["status"] = "found (unverified — check manually, some sites soft-404)"
            elif resp.status_code == platform.not_found_status:
                result["status"] = "not_found"
            else:
                result["status"] = f"unclear (HTTP {resp.status_code})"

    except requests.exceptions.Timeout:
        result["status"] = "timeout"
    except requests.exceptions.RequestException as e:
        result["status"] = f"error ({type(e).__name__})"

    return result


def run_checks(username: str, max_workers: int = 4) -> list:
    """Run all platform checks concurrently and return results."""
    results = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(check_platform, p, username): p for p in PLATFORMS}
        for future in as_completed(futures):
            results.append(future.result())
    # Sort for consistent, readable output
    order = {p.name: i for i, p in enumerate(PLATFORMS)}
    results.sort(key=lambda r: order.get(r["platform"], 99))
    return results


def print_report(username: str, results: list):
    print("=" * 60)
    print(f"USERNAME OSINT REPORT: {username}")
    print("=" * 60)
    for r in results:
        print(f"[{r['platform']:12}] {r['status']:45} {r['url']}")
    print("=" * 60)
    found = [r for r in results if r["status"].startswith("found")]
    print(f"Summary: {len(found)}/{len(results)} platforms show a potential match")
    print("\nNote: results are indicative, not conclusive. Always verify manually")
    print("before drawing investigative conclusions, especially for profile-page")
    print("checks (some platforms return HTTP 200 even for non-existent users).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Check whether a username exists across multiple public platforms."
    )
    parser.add_argument("username", help="The username/handle to search for")
    args = parser.parse_args()

    start = time.time()
    results = run_checks(args.username)
    print_report(args.username, results)
    print(f"\nCompleted in {time.time() - start:.2f}s")

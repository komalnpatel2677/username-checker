# Username OSINT Checker

A command-line tool that checks whether a given username exists across
multiple public platforms, useful as a starting point for investigative
footprinting — e.g. taking a handle from an abuse report, a leaked
credential dump, or a threat actor alias and quickly seeing where else
that identity shows up publicly.

## Overview

Investigators often start with a single data point (a username, an email,
a domain) and need to build out a picture of related public presence.
This tool automates the first, most tedious step of that process: manually
checking a handle against a list of platforms one by one.

It checks each platform concurrently (using a thread pool) and reports
whether a public profile appears to exist, is confirmed absent, or is
unclear/rate-limited.

## Tools & Skills Used

- **Python** — `requests` for HTTP, `concurrent.futures.ThreadPoolExecutor` for concurrent checks, `dataclasses` and `argparse` for clean structure/CLI
- OSINT investigative technique: username footprinting / cross-platform account correlation
- Defensive coding: timeout handling, distinguishing API-based checks (reliable) from profile-page checks (can produce false positives due to "soft 404" pages)

## Ethical Use

This tool only checks whether a **public** profile page or public API
endpoint returns a normal response for a given username — the same thing
a person could do manually by visiting each site. It does not:

- Scrape private data
- Bypass authentication or rate limits
- Access anything not already publicly visible

This is a legitimate technique used in fraud investigation, abuse/threat
research, and brand protection. It should **never** be used to harass,
stalk, or dox individuals. Always verify findings manually before drawing
investigative conclusions — profile-page checks in particular can produce
false positives on platforms that return HTTP 200 for non-existent users
("soft 404s").

## How to Run

```bash
pip install -r requirements.txt
python username_checker.py <username>
```

Example:
```bash
python username_checker.py torvalds
```

## Example Output

```
============================================================
USERNAME OSINT REPORT: torvalds
============================================================
[GitHub      ] found                                         https://api.github.com/users/torvalds
[Reddit      ] not_found                                     https://www.reddit.com/user/torvalds/about.json
[Twitter/X   ] found (unverified — check manually, some sites soft-404)   https://x.com/torvalds
...
============================================================
Summary: 2/6 platforms show a potential match
```

## Extending It

Adding a new platform is one line — add an entry to the `PLATFORMS` list
in `username_checker.py`:

```python
PlatformCheck("PlatformName", "https://example.com/{}", method="profile")
```

Use `method="api"` for platforms with a public JSON API (more reliable),
or `method="profile"` for a plain profile-page HTTP check.

## Limitations

- Profile-page checks (not API-based) can produce false positives on sites
  with soft-404 pages — always verify manually
- Some platforms rate-limit or block automated requests entirely (this is
  expected and handled gracefully, shown as "unclear" or "error")
- This is a starting point for investigation, not a conclusive identity match

## Next Steps

- Add more platforms
- Add support for checking a list of usernames from a file (batch mode)
- Add output as CSV/JSON for feeding into other investigative tooling
- Add optional proxy/rate-limit handling for large-scale batch checks

"""
External API checks:
  1. OpenPhish  — free feed, no key needed
  2. VirusTotal — requires API key in .env
"""

import urllib.request
import urllib.parse
import urllib.error
import json
import base64
import time
import os
import sys

_ROOT = os.path.dirname(os.path.abspath(__file__))
for _ in range(3): _ROOT = os.path.dirname(_ROOT)
if _ROOT not in sys.path: sys.path.insert(0, _ROOT)

from config.settings import VIRUSTOTAL_API_KEY

# ── OpenPhish feed cache ────────────────────────────────────────────────────
_OPENPHISH_CACHE      = set()
_OPENPHISH_LAST_FETCH = 0
_OPENPHISH_TTL        = 6 * 3600  # refresh every 6 hours


def _load_openphish_feed() -> set:
    """Fetch and cache the OpenPhish free feed."""
    global _OPENPHISH_CACHE, _OPENPHISH_LAST_FETCH

    now = time.time()
    if _OPENPHISH_CACHE and (now - _OPENPHISH_LAST_FETCH) < _OPENPHISH_TTL:
        return _OPENPHISH_CACHE

    try:
        req = urllib.request.Request(
            "https://openphish.com/feed.txt",
            headers={"User-Agent": "PhishGuard/1.0 Security Research Tool"}
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = resp.read().decode("utf-8", errors="ignore")

        urls = {line.strip().lower() for line in data.splitlines() if line.strip()}
        _OPENPHISH_CACHE      = urls
        _OPENPHISH_LAST_FETCH = now
        return urls

    except Exception:
        return _OPENPHISH_CACHE  # return stale cache on failure


def check_openphish(url: str) -> dict:
    """Check if URL is in the OpenPhish feed."""
    try:
        feed = _load_openphish_feed()

        if not feed:
            return {
                "available": False,
                "flagged": False,
                "reason": "Could not fetch OpenPhish feed — check internet connection"
            }

        # Normalize URL for comparison
        normalized = url.strip().lower()
        # Also check base domain match
        flagged = normalized in feed or any(
            normalized.startswith(phish_url) or phish_url.startswith(normalized)
            for phish_url in feed
            if len(phish_url) > 10
        )

        return {
            "available": True,
            "flagged": flagged,
            "feed_size": len(feed),
            "summary": f"FLAGGED in OpenPhish feed ({len(feed)} known phishing URLs)"
                       if flagged else f"Not in OpenPhish feed ({len(feed)} URLs checked)"
        }

    except Exception as e:
        return {
            "available": False,
            "flagged": False,
            "reason": f"OpenPhish error: {str(e)}"
        }


# ── VirusTotal ──────────────────────────────────────────────────────────────

def _has_vt_key() -> bool:
    return bool(VIRUSTOTAL_API_KEY) and \
           VIRUSTOTAL_API_KEY not in ("", "YOUR_VT_KEY_HERE", "your_vt_key_here")


def _vt_get(endpoint: str) -> dict:
    req = urllib.request.Request(
        f"https://www.virustotal.com/api/v3/{endpoint}",
        headers={"x-apikey": VIRUSTOTAL_API_KEY}
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode())


def _vt_post_url(url: str) -> str:
    data = urllib.parse.urlencode({"url": url}).encode()
    req = urllib.request.Request(
        "https://www.virustotal.com/api/v3/urls",
        data=data,
        headers={
            "x-apikey": VIRUSTOTAL_API_KEY,
            "Content-Type": "application/x-www-form-urlencoded"
        }
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        result = json.loads(resp.read().decode())
    return result["data"]["id"]


def _parse_vt_stats(stats: dict) -> dict:
    malicious  = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless   = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)
    total      = malicious + suspicious + harmless + undetected

    if total == 0:
        return {"available": True, "flagged": False,
                "error": "No scan data yet — VT analysis still pending"}

    flagged = malicious > 0 or suspicious > 0
    return {
        "available": True,
        "flagged": flagged,
        "malicious": malicious,
        "suspicious": suspicious,
        "total_engines": total,
        "summary": f"{malicious} malicious, {suspicious} suspicious / {total} engines"
                   if flagged else f"Clean — 0/{total} engines flagged"
    }


def check_virustotal(url: str) -> dict:
    if not _has_vt_key():
        return {"available": False, "flagged": False,
                "reason": "No VirusTotal API key in .env"}

    try:
        # Try cached report first
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        try:
            data  = _vt_get(f"urls/{url_id}")
            stats = data["data"]["attributes"]["last_analysis_stats"]
            total = sum(stats.values())
            if total > 0:
                return _parse_vt_stats(stats)
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise

        # Submit for fresh analysis
        analysis_id = _vt_post_url(url)

        # Poll up to 3x with 5s gaps
        for _ in range(3):
            time.sleep(5)
            analysis = _vt_get(f"analyses/{analysis_id}")
            status   = analysis["data"]["attributes"].get("status", "")
            stats    = analysis["data"]["attributes"].get("stats", {})
            if status == "completed":
                return _parse_vt_stats(stats)

        return {"available": True, "flagged": False,
                "error": "VT analysis still queued — try again in a moment"}

    except urllib.error.HTTPError as e:
        msgs = {
            401: "Invalid API key — check VIRUSTOTAL_API_KEY in .env",
            429: "Rate limit — free tier: 4 requests/min, 500/day"
        }
        return {"available": True, "flagged": False,
                "error": msgs.get(e.code, f"HTTP {e.code}: {e.reason}")}

    except urllib.error.URLError as e:
        return {"available": True, "flagged": False,
                "error": f"Network error: {str(e.reason)}"}

    except Exception as e:
        return {"available": True, "flagged": False,
                "error": f"Unexpected: {str(e)}"}


# ── Combined ────────────────────────────────────────────────────────────────

def run_all_api_checks(url: str) -> dict:
    op = check_openphish(url)
    vt = check_virustotal(url)

    api_score_boost = 0
    api_flags       = []

    if op.get("flagged"):
        api_score_boost += 50
        api_flags.append(f"OpenPhish: {op.get('summary', 'Found in phishing feed')}")

    if vt.get("flagged"):
        api_score_boost += 40
        api_flags.append(f"VirusTotal: {vt.get('summary', 'Flagged as malicious')}")

    return {
        "openphish":            op,
        "virustotal":           vt,
        "google_safe_browsing": {"available": False, "reason": "Disabled"},
        "api_score_boost":      api_score_boost,
        "api_flags":            api_flags
    }

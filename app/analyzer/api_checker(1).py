"""
VirusTotal API checker — submit URL, poll for result, return verdict.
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


def _has_key(key: str) -> bool:
    return bool(key) and key not in ("", "YOUR_VT_KEY_HERE", "your_vt_key_here")


def _get(endpoint: str) -> dict:
    """GET request to VT API."""
    req = urllib.request.Request(
        f"https://www.virustotal.com/api/v3/{endpoint}",
        headers={"x-apikey": VIRUSTOTAL_API_KEY}
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode())


def _post_url(url: str) -> str:
    """Submit URL to VT, return analysis ID."""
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


def _parse_stats(stats: dict, source: str) -> dict:
    """Turn raw stats dict into a clean result."""
    malicious  = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless   = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)
    total      = malicious + suspicious + harmless + undetected

    flagged = malicious > 0 or suspicious > 0

    if total == 0:
        return {
            "available": True,
            "flagged": False,
            "error": f"No scan results yet from {source} — try again in a moment"
        }

    summary = (
        f"{malicious} malicious, {suspicious} suspicious out of {total} engines"
        if flagged else
        f"Clean — 0/{total} engines flagged"
    )

    return {
        "available": True,
        "flagged": flagged,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "total_engines": total,
        "summary": summary
    }


def check_virustotal(url: str) -> dict:
    if not _has_key(VIRUSTOTAL_API_KEY):
        return {
            "available": False,
            "flagged": False,
            "reason": "No VirusTotal API key configured in .env"
        }

    try:
        # Step 1 — try fetching existing report first (avoids wasting quota)
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        try:
            data   = _get(f"urls/{url_id}")
            stats  = data["data"]["attributes"]["last_analysis_stats"]
            result = _parse_stats(stats, "cached")

            # If cached but has real results, return immediately
            total = stats.get("malicious",0) + stats.get("suspicious",0) + \
                    stats.get("harmless",0) + stats.get("undetected",0)
            if total > 0:
                return result

        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise  # unexpected error, bubble up

        # Step 2 — URL not cached or empty, submit for fresh analysis
        analysis_id = _post_url(url)

        # Step 3 — poll analysis result (max 3 attempts, 5s apart)
        for attempt in range(3):
            time.sleep(5)
            analysis = _get(f"analyses/{analysis_id}")
            status   = analysis["data"]["attributes"].get("status", "")
            stats    = analysis["data"]["attributes"].get("stats", {})

            if status == "completed":
                return _parse_stats(stats, "fresh analysis")

        # Still queued after polling
        return {
            "available": True,
            "flagged": False,
            "error": "VT analysis still queued — scan took too long, try again"
        }

    except urllib.error.HTTPError as e:
        if e.code == 401:
            return {"available": True, "flagged": False,
                    "error": "Invalid API key — check VIRUSTOTAL_API_KEY in .env"}
        elif e.code == 429:
            return {"available": True, "flagged": False,
                    "error": "Rate limit hit — free tier: 4 requests/min, 500/day"}
        else:
            body = e.read().decode() if hasattr(e, "read") else ""
            return {"available": True, "flagged": False,
                    "error": f"HTTP {e.code}: {e.reason} — {body[:80]}"}

    except urllib.error.URLError as e:
        return {"available": True, "flagged": False,
                "error": f"Network error — {str(e.reason)}"}

    except Exception as e:
        return {"available": True, "flagged": False,
                "error": f"Unexpected: {str(e)}"}


def run_all_api_checks(url: str) -> dict:
    vt = check_virustotal(url)

    api_score_boost = 0
    api_flags       = []

    if vt.get("flagged"):
        api_score_boost += 40
        api_flags.append(f"VirusTotal: {vt.get('summary', 'flagged as malicious')}")

    return {
        "virustotal": vt,
        "google_safe_browsing": {"available": False, "reason": "Disabled"},
        "api_score_boost": api_score_boost,
        "api_flags": api_flags
    }

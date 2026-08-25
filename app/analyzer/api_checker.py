"""
External API check: VirusTotal only.
GSB removed — too complicated for local use.
"""

import urllib.request
import urllib.error
import json
import base64
import os
import sys

_ROOT = os.path.dirname(os.path.abspath(__file__))
for _ in range(3): _ROOT = os.path.dirname(_ROOT)
if _ROOT not in sys.path: sys.path.insert(0, _ROOT)

from config.settings import VIRUSTOTAL_API_KEY


def _has_key(key: str) -> bool:
    return bool(key) and key not in ("", "YOUR_VT_KEY_HERE", "your_vt_key_here")


def check_virustotal(url: str) -> dict:
    if not _has_key(VIRUSTOTAL_API_KEY):
        return {
            "available": False,
            "flagged": False,
            "reason": "No VirusTotal API key configured"
        }

    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        req = urllib.request.Request(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": VIRUSTOTAL_API_KEY}
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())

        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values())

        flagged = malicious > 0 or suspicious > 0
        return {
            "available": True,
            "flagged": flagged,
            "malicious": malicious,
            "suspicious": suspicious,
            "total_engines": total,
            "summary": f"{malicious} malicious, {suspicious} suspicious / {total} engines"
                       if flagged else f"Clean — 0 engines flagged out of {total}"
        }

    except urllib.error.HTTPError as e:
        # 404 = URL not yet in VT database, submit it first
        if e.code == 404:
            return _submit_and_fetch(url)
        elif e.code == 401:
            return {"available": True, "flagged": False, "error": "Invalid API key — check your .env file"}
        elif e.code == 429:
            return {"available": True, "flagged": False, "error": "API rate limit hit — free tier allows 4 requests/min"}
        else:
            return {"available": True, "flagged": False, "error": f"HTTP {e.code}: {e.reason}"}

    except urllib.error.URLError as e:
        return {"available": True, "flagged": False, "error": f"Network error: {str(e.reason)}"}

    except Exception as e:
        return {"available": True, "flagged": False, "error": f"Unexpected error: {str(e)}"}


def _submit_and_fetch(url: str) -> dict:
    """Submit URL to VT for analysis, then fetch result."""
    try:
        # Submit
        data = urllib.parse.urlencode({"url": url}).encode()
        req = urllib.request.Request(
            "https://www.virustotal.com/api/v3/urls",
            data=data,
            headers={"x-apikey": VIRUSTOTAL_API_KEY, "Content-Type": "application/x-www-form-urlencoded"}
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            submit_data = json.loads(resp.read().decode())

        analysis_id = submit_data.get("data", {}).get("id", "")
        if not analysis_id:
            return {"available": True, "flagged": False, "summary": "Submitted to VT — check back in a moment"}

        # Fetch analysis result
        import time
        time.sleep(3)
        req2 = urllib.request.Request(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers={"x-apikey": VIRUSTOTAL_API_KEY}
        )
        with urllib.request.urlopen(req2, timeout=15) as resp2:
            result = json.loads(resp2.read().decode())

        stats = result.get("data", {}).get("attributes", {}).get("stats", {})
        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values())
        flagged    = malicious > 0 or suspicious > 0

        return {
            "available": True,
            "flagged": flagged,
            "malicious": malicious,
            "suspicious": suspicious,
            "total_engines": total,
            "summary": f"{malicious} malicious, {suspicious} suspicious / {total} engines"
                       if flagged else f"Clean — 0 engines flagged out of {total}"
        }

    except Exception as e:
        return {"available": True, "flagged": False, "error": f"Submit failed: {str(e)}"}


def run_all_api_checks(url: str) -> dict:
    import urllib.parse

    vt = check_virustotal(url)

    api_score_boost = 0
    api_flags = []

    if vt.get("flagged"):
        api_score_boost += 40
        api_flags.append(f"VirusTotal: {vt.get('summary', 'flagged as malicious')}")

    return {
        "virustotal": vt,
        # GSB removed
        "google_safe_browsing": {"available": False, "reason": "Disabled"},
        "api_score_boost": api_score_boost,
        "api_flags": api_flags
    }


# needed for _submit_and_fetch
import urllib.parse

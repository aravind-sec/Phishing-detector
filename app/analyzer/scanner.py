"""
Master scanner — combines heuristics + API checks into one result.
"""

import os
import os, sys
_ROOT = os.path.dirname(os.path.abspath(__file__))
for _ in range(3): _ROOT = os.path.dirname(_ROOT)
if _ROOT not in sys.path: sys.path.insert(0, _ROOT)

from app.analyzer.heuristics import analyze as heuristic_analyze
from app.analyzer.api_checker import run_all_api_checks


def scan_url(url: str, use_apis: bool = True) -> dict:
    url = url.strip()
    if not url:
        return {"error": "No URL provided"}

    # Layer 1: Heuristics
    heuristic_result = heuristic_analyze(url)

    # Layer 2: APIs
    api_result = {"virustotal": {"available": False}, "google_safe_browsing": {"available": False},
                  "api_score_boost": 0, "api_flags": []}
    if use_apis:
        api_result = run_all_api_checks(url)

    # Combine scores
    combined_score = min(heuristic_result["score"] + api_result["api_score_boost"], 100)
    all_flags = heuristic_result["flags"] + api_result["api_flags"]
    confidence = round(min(combined_score * 1.1, 99.9), 1)

    if combined_score >= 50:
        verdict = "PHISHING"
        risk_level = "HIGH"
    elif combined_score >= 25:
        verdict = "SUSPICIOUS"
        risk_level = "MEDIUM"
    else:
        verdict = "LIKELY SAFE"
        risk_level = "LOW"

    return {
        "url": url,
        "verdict": verdict,
        "risk_level": risk_level,
        "confidence": confidence,
        "combined_score": combined_score,
        "flags": all_flags,
        "heuristics": heuristic_result,
        "apis": api_result,
        "details": heuristic_result.get("details", {})
    }

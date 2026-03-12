import os
import os, sys
_ROOT = os.path.dirname(os.path.abspath(__file__))
for _ in range(0): _ROOT = os.path.dirname(_ROOT)
if _ROOT not in sys.path: sys.path.insert(0, _ROOT)

"""
Heuristic-based phishing URL analysis.
No API keys needed — pure rule engine.
"""

import re
import math
from urllib.parse import urlparse


SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
                   ".zip", ".review", ".country", ".kim", ".science", ".work"}

BRAND_KEYWORDS = [
    "paypal", "apple", "google", "microsoft", "amazon", "facebook", "netflix",
    "instagram", "twitter", "bank", "secure", "account", "update", "login",
    "verify", "ebay", "dropbox", "linkedin", "whatsapp", "steam"
]


def _entropy(s: str) -> float:
    if not s:
        return 0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    return -sum((f / len(s)) * math.log2(f / len(s)) for f in freq.values())


def analyze(url: str) -> dict:
    flags = []
    score = 0  # higher = more suspicious

    # ── Parse ──────────────────────────────────────────────────────────────
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    try:
        parsed = urlparse(url)
        domain = parsed.netloc or ""
        path = parsed.path or ""
        full_url = url
    except Exception:
        return {"flags": ["Invalid URL"], "score": 100, "verdict": "PHISHING", "confidence": 99.0}

    # ── Check: IP address as host ───────────────────────────────────────────
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}", domain):
        flags.append("IP address used instead of domain name")
        score += 35

    # ── Check: URL length ───────────────────────────────────────────────────
    if len(full_url) > 100:
        flags.append(f"Abnormally long URL ({len(full_url)} chars)")
        score += 10
    elif len(full_url) > 75:
        score += 5

    # ── Check: HTTPS ─────────────────────────────────────────────────────────
    if parsed.scheme != "https":
        flags.append("No HTTPS — connection is unencrypted")
        score += 15

    # ── Check: Subdomain depth ───────────────────────────────────────────────
    parts = domain.split(".")
    subdomain_count = len(parts) - 2
    if subdomain_count >= 3:
        flags.append(f"Excessive subdomains ({subdomain_count} levels deep)")
        score += 20
    elif subdomain_count == 2:
        score += 8

    # ── Check: Suspicious TLD ────────────────────────────────────────────────
    tld = "." + parts[-1] if parts else ""
    if tld in SUSPICIOUS_TLDS:
        flags.append(f"Suspicious TLD: {tld}")
        score += 20

    # ── Check: @ symbol in URL ───────────────────────────────────────────────
    if "@" in full_url:
        flags.append("'@' symbol in URL — browser ignores everything before it")
        score += 30

    # ── Check: Double slash redirect ─────────────────────────────────────────
    if "//" in path:
        flags.append("Double slash redirect detected in path")
        score += 15

    # ── Check: Hyphen abuse in domain ────────────────────────────────────────
    hyphen_count = domain.count("-")
    if hyphen_count >= 3:
        flags.append(f"Excessive hyphens in domain ({hyphen_count})")
        score += 15
    elif hyphen_count >= 2:
        score += 5

    # ── Check: Brand name in subdomain/path but not as real domain ───────────
    for brand in BRAND_KEYWORDS:
        if brand in domain.lower() and not domain.lower().startswith(brand):
            flags.append(f"Brand name '{brand}' used misleadingly in domain")
            score += 25
            break

    # ── Check: Digits in domain (typosquatting) ──────────────────────────────
    digit_ratio = sum(c.isdigit() for c in parts[0] if parts) / max(len(parts[0]), 1)
    if digit_ratio > 0.3:
        flags.append("High digit ratio in domain — possible typosquatting")
        score += 15

    # ── Check: URL entropy (randomness = generated domain) ───────────────────
    domain_entropy = _entropy(domain.split(".")[0])
    if domain_entropy > 4.0:
        flags.append(f"High domain entropy ({domain_entropy:.2f}) — looks auto-generated")
        score += 20

    # ── Check: Suspicious keywords in path ───────────────────────────────────
    suspicious_path_words = ["login", "signin", "verify", "update", "secure",
                             "account", "banking", "confirm", "password", "credential"]
    for word in suspicious_path_words:
        if word in path.lower():
            flags.append(f"Suspicious keyword in path: '{word}'")
            score += 10
            break

    # ── Check: Port in URL (non-standard) ────────────────────────────────────
    if parsed.port and parsed.port not in (80, 443):
        flags.append(f"Non-standard port: {parsed.port}")
        score += 15

    # ── Check: URL shortener ─────────────────────────────────────────────────
    shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
                  "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"]
    if any(s in domain for s in shorteners):
        flags.append("URL shortener detected — hides real destination")
        score += 20

    # ── Verdict ───────────────────────────────────────────────────────────────
    score = min(score, 100)
    confidence = round(min(score * 1.2, 99.0), 1)

    if score >= 50:
        verdict = "PHISHING"
    elif score >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LIKELY SAFE"
        if not flags:
            flags.append("No heuristic red flags detected")

    return {
        "flags": flags,
        "score": score,
        "verdict": verdict,
        "confidence": confidence,
        "details": {
            "domain": domain,
            "scheme": parsed.scheme,
            "tld": tld,
            "url_length": len(full_url),
            "subdomain_depth": subdomain_count,
            "entropy": round(domain_entropy, 2),
        }
    }

from __future__ import annotations
from typing import Dict, Any


def score_ioc(ioc_type: str, enrichment: Dict[str, Any]) -> tuple[int, str]:
    # Simple scoring model you can extend (weights, Bayesian update, etc.)
    score = 0

    vt = enrichment.get("virustotal") or {}
    if vt.get("mode") == "mock":
        rep = vt.get("reputation")
        score += {"benign": 0, "suspicious": 30, "malicious": 70}.get(rep, 10)

    ab = enrichment.get("abuseipdb") or {}
    if ab.get("mode") == "mock":
        score += int(ab.get("abuseConfidenceScore", 0)) * 0.6

    # Clamp
    score = int(max(0, min(100, score)))

    if score >= 75:
        return score, "malicious"
    if score >= 35:
        return score, "suspicious"
    if score == 0:
        return score, "unknown"
    return score, "benign"

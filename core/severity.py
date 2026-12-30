"""Shared severity and CVSS normalization for scan consumers."""

from typing import Optional


def normalize_severity(value) -> str:
    if isinstance(value, dict):
        score = value.get("score")
        if isinstance(score, str):
            score = score.lower()
            if score in ("critical", "high", "medium", "low"):
                return score
            try:
                score = float(score)
            except ValueError:
                return score or "unknown"
        if isinstance(score, (int, float)):
            if score >= 9.0:
                return "critical"
            if score >= 7.0:
                return "high"
            if score >= 4.0:
                return "medium"
            if score > 0:
                return "low"
        return "unknown"
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict) and item.get("score") not in (None, ""):
                return normalize_severity(item)
        return "unknown"
    if isinstance(value, str):
        lower = value.lower()
        if lower in ("critical", "high", "medium", "low"):
            return lower
        try:
            return normalize_severity({"score": float(lower)})
        except ValueError:
            return "unknown"
    return "unknown"


def extract_cvss_score(value) -> Optional[float]:
    if isinstance(value, dict):
        score = value.get("score")
        if isinstance(score, (int, float)):
            return float(score)
        if isinstance(score, str):
            try:
                return float(score)
            except ValueError:
                return None
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                score = extract_cvss_score(item)
                if score is not None:
                    return score
    return None

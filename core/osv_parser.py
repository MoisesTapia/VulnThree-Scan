"""Parse OSV responses independently of HTTP and caching."""

from typing import Any, Dict


def extract_severity(vuln_data: Dict[str, Any]):
    """Derive a base score from supported CVSS vectors without discarding them."""
    from cvss import CVSS2, CVSS3, CVSS4, CVSSError

    severities = vuln_data.get("severity", [])
    parsed = []
    if isinstance(severities, list):
        for item in severities:
            if not isinstance(item, dict) or not isinstance(item.get("score"), str):
                continue
            vector = item["score"]
            kind = item.get("type")
            try:
                if kind == "CVSS_V4" and vector.startswith("CVSS:4.0/"):
                    score = CVSS4(vector).scores()[0]
                elif kind == "CVSS_V3" and vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
                    score = CVSS3(vector).scores()[0]
                elif kind == "CVSS_V2" and not vector.startswith("CVSS:"):
                    score = CVSS2(vector).scores()[0]
                else:
                    continue
            except CVSSError:
                continue
            parsed.append({"type": kind, "score": float(score), "vector": vector})
    if parsed:
        return max(parsed, key=lambda item: item["score"])
    database_specific = vuln_data.get("database_specific")
    if isinstance(database_specific, dict):
        severity = database_specific.get("severity")
        if isinstance(severity, str) and severity.lower() in ("critical", "high", "medium", "low"):
            return severity.lower()
    return "UNKNOWN"


def parse_osv_response(data: Any, version: str) -> Dict[str, Any]:
    """Validate a response and preserve both findings and coverage limitations."""
    if not isinstance(data, dict) or ("vulns" not in data and data and "next_page_token" not in data):
        return {"version": version, "error": "OSV returned an unrecognized response."}
    vulns = data.get("vulns", [])
    if not isinstance(vulns, list):
        return {"version": version, "error": "OSV returned an invalid vulnerability list."}

    valid_vulns = [v for v in vulns if isinstance(v, dict) and isinstance(v.get("id"), str) and v["id"]]
    result = {
        "version": version,
        "vulnerabilities": [
            {
                "id": v.get("id"),
                "summary": v.get("summary"),
                "details": v.get("details"),
                "severity": extract_severity(v),
                "raw_severity": v.get("severity", []),
                "references": v.get("references", []),
                "aliases": v.get("aliases", []),
            }
            for v in valid_vulns
        ],
    }
    issues = []
    if len(valid_vulns) != len(vulns):
        issues.append("OSV returned invalid findings.")
    if data.get("next_page_token"):
        issues.append("OSV results are paginated; additional pages were not retrieved.")
    if issues:
        result["coverage_status"] = "partial" if valid_vulns else "failed"
        result["coverage_error"] = " ".join(issues)
    return result

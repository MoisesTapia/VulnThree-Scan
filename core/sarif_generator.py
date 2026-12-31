"""SARIF v2.1.0 report generator.

Generates a SARIF (Static Analysis Results Interchange Format) JSON document
compatible with GitHub Code Scanning and similar security tools.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from core import __version__


_SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
_SARIF_VERSION = "2.1.0"


def _severity_to_sarif_level(severity: str | None) -> str:
    """Map vulnerability severity to SARIF level.

    SARIF levels: error, warning, note, none.
    """
    if not severity:
        return "note"
    s = severity.lower()
    if s == "critical":
        return "error"
    if s == "high":
        return "error"
    if s in ("medium", "moderate"):
        return "warning"
    return "note"


def generate_sarif_report(scan_data: dict) -> str:
    """Generate a SARIF v2.1.0 JSON report.

    Args:
        scan_data: Dictionary with scan metadata and results.

    Returns:
        SARIF JSON string.
    """
    results_list = scan_data.get("results", [])

    # Build rules (one per unique vuln_id)
    rules_map: dict[str, dict] = {}
    sarif_results = []

    for r in results_list:
        vuln_id = r.get("vuln_id") or f"UNKNOWN-{r.get('package_name', 'pkg')}"
        severity = r.get("severity") or "unknown"
        summary = r.get("summary") or "No description available."
        package_name = r.get("package_name") or "unknown"
        package_version = r.get("package_version") or "unknown"

        # Register rule if not seen
        if vuln_id not in rules_map:
            rules_map[vuln_id] = {
                "id": vuln_id,
                "shortDescription": {"text": f"{vuln_id} in {package_name}"},
                "fullDescription": {"text": summary},
                "defaultConfiguration": {
                    "level": _severity_to_sarif_level(severity),
                },
                "properties": {
                    "tags": ["security", "vulnerability", severity.lower()],
                },
            }

        # Build result
        sarif_result = {
            "ruleId": vuln_id,
            "level": _severity_to_sarif_level(severity),
            "message": {
                "text": f"{severity.upper()} vulnerability {vuln_id} found in "
                        f"{package_name}=={package_version}: {summary}",
            },
            "locations": [
                {
                    "logicalLocations": [
                        {
                            "name": package_name,
                            "kind": "module",
                            "fullyQualifiedName": f"{package_name}=={package_version}",
                        }
                    ],
                }
            ],
            "properties": {
                "cvssScore": r.get("cvss_score"),
                "source": r.get("source"),
                "packageName": package_name,
                "packageVersion": package_version,
            },
        }
        sarif_results.append(sarif_result)

    sarif_doc = {
        "$schema": _SARIF_SCHEMA,
        "version": _SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VulnThree",
                        "version": __version__,
                        "informationUri": "https://github.com/vulnthree",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": sarif_results,
                "invocations": [
                    {
                        "executionSuccessful": (
                            scan_data.get("status") == "completed" and bool(scan_data.get("coverage"))
                        ),
                        "startTimeUtc": scan_data.get("started_at") or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                        "endTimeUtc": scan_data.get("completed_at") or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    }
                ],
                "properties": {
                    "scanStatus": scan_data.get("status", "unverified"),
                    "coverage": scan_data.get("coverage") or [],
                },
            }
        ],
    }

    return json.dumps(sarif_doc, indent=2, default=str)

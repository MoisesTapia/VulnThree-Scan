"""JSON report generator.

Produces a formatted JSON document from scan data.
"""

import json
from datetime import datetime

from core import __version__


def generate_json_report(scan_data: dict) -> str:
    """Generate a JSON report string from scan data.

    Args:
        scan_data: Dictionary with scan metadata and results.

    Returns:
        Pretty-printed JSON string.
    """
    report = {
        "report_metadata": {
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "tool": "VulnThree",
            "version": __version__,
        },
        "scan": {
            "id": scan_data["scan_id"],
            "type": scan_data["scan_type"],
            "status": scan_data["status"],
            "coverage": scan_data.get("coverage"),
            "packages_input": scan_data["packages_input"],
            "total_packages": scan_data["total_packages"],
            "total_vulnerabilities": scan_data["total_vulnerabilities"],
            "severity_counts": {
                "critical": scan_data["critical_count"],
                "high": scan_data["high_count"],
                "medium": scan_data["medium_count"],
                "low": scan_data["low_count"],
            },
            "started_at": scan_data["started_at"],
            "completed_at": scan_data["completed_at"],
        },
        "vulnerabilities": scan_data["results"],
    }
    return json.dumps(report, indent=2, default=str)

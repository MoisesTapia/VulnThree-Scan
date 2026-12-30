"""JUnit XML report generator.

Generates a JUnit XML report where each vulnerability is represented as a
test case failure, grouped into test suites by severity level.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from xml.etree import ElementTree as ET
from xml.etree.ElementTree import Element, SubElement, tostring


def _xml_text(value):
    text = str(value)
    return "".join(
        char if ord(char) in (9, 10, 13) or 0x20 <= ord(char) <= 0xD7FF
        or 0xE000 <= ord(char) <= 0xFFFD or 0x10000 <= ord(char) <= 0x10FFFF
        else "\uFFFD"
        for char in text
    )


def generate_junit_report(scan_data: dict) -> str:
    """Generate a JUnit XML report.

    Each severity level becomes a `<testsuite>` and each vulnerability
    becomes a `<testcase>` with a `<failure>` element.

    Args:
        scan_data: Dictionary with scan metadata and results.

    Returns:
        JUnit XML string.
    """
    results = scan_data.get("results", [])
    scan_id = scan_data.get("scan_id", 0)
    incomplete = scan_data.get("status") != "completed" or not scan_data.get("coverage")

    # Group by severity
    by_severity: dict[str, list[dict]] = defaultdict(list)
    for r in results:
        sev = (r.get("severity") or "unknown").lower()
        by_severity[sev].append(r)

    # Build XML
    testsuites = Element("testsuites")
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    suite_id = 0
    seen_names = set()

    standard_severities = ("critical", "high", "medium", "low", "unknown")
    for severity in (*standard_severities, *(s for s in by_severity if s not in standard_severities)):
        vulns = by_severity.get(severity, [])
        if not vulns:
            continue

        testsuite = SubElement(testsuites, "testsuite", {
            "id": str(suite_id), "name": _xml_text(f"severity-{severity}"),
            "package": _xml_text(f"vulnthree.scan.{scan_id}"), "hostname": "not-recorded",
            "timestamp": timestamp, "time": "0", "tests": str(len(vulns)),
            "failures": str(len(vulns)), "errors": "0",
        })
        suite_id += 1
        SubElement(testsuite, "properties")

        for v in vulns:
            vuln_id = v.get("vuln_id") or "UNKNOWN"
            package_name = v.get("package_name") or "unknown"
            package_version = v.get("package_version") or ""
            summary = v.get("summary") or "No description available."
            cvss = v.get("cvss_score")
            source = v.get("source") or ""

            classname = _xml_text(" ".join(f"vulnthree.{severity}.{package_name}".split()))
            base_name = _xml_text(" ".join(f"{vuln_id} in {package_name}=={package_version} [{source}]".split()))
            name = base_name
            suffix = 2
            while name in seen_names:
                name = f"{base_name} #{suffix}"
                suffix += 1
            seen_names.add(name)
            testcase = SubElement(testsuite, "testcase", {
                "name": name, "classname": classname, "time": "0",
            })

            failure = SubElement(testcase, "failure")
            failure.set("message", _xml_text(f"{severity.upper()}: {vuln_id}"))
            failure.set("type", _xml_text(f"vulnerability-{severity}"))

            detail_lines = [
                f"Vulnerability: {vuln_id}",
                f"Package: {package_name}=={package_version}",
                f"Severity: {severity.upper()}",
                f"CVSS Score: {cvss if cvss is not None else 'N/A'}",
                f"Source: {source}",
                f"Summary: {summary}",
            ]
            failure.text = _xml_text("\n".join(detail_lines))
        SubElement(testsuite, "system-out")
        SubElement(testsuite, "system-err")

    suite = SubElement(testsuites, "testsuite", {
        "id": str(suite_id), "name": "scan-coverage", "package": _xml_text(f"vulnthree.scan.{scan_id}"),
        "hostname": "not-recorded", "timestamp": timestamp, "time": "0",
        "tests": "1", "failures": "0", "errors": str(int(incomplete)),
    })
    SubElement(suite, "properties")
    case = SubElement(suite, "testcase", {
        "name": "source coverage", "classname": "vulnthree.coverage", "time": "0",
    })
    if incomplete:
        error = SubElement(case, "error", {
            "message": _xml_text(f"Scan is {scan_data.get('status', 'unverified')}"),
            "type": "incomplete-scan",
        })
        lines = [
            f"{item.get('package_name') or 'unknown'}: {item.get('source') or 'unknown'} "
            f"({item.get('status') or 'unknown'}): {item.get('error') or 'no details'}"
            for item in (scan_data.get("coverage") or [])
            if item.get("status") != "success"
        ]
        error.text = _xml_text("\n".join(lines)) or "Source coverage was incomplete or unavailable."
    SubElement(suite, "system-out")
    SubElement(suite, "system-err")

    # Pretty-print XML using ElementTree's built-in indent (safe, no external parsing)
    if hasattr(ET, "indent"):
        ET.indent(testsuites, space="  ")
    xml_str = tostring(testsuites, encoding="unicode", xml_declaration=True)
    return xml_str

"""JUnit XML report generator.

Generates a JUnit XML report where each vulnerability is represented as a
test case failure, grouped into test suites by severity level.
"""

from collections import defaultdict
from datetime import datetime
from xml.etree.ElementTree import Element, SubElement, tostring
from xml.dom.minidom import parseString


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

    # Group by severity
    by_severity: dict[str, list[dict]] = defaultdict(list)
    for r in results:
        sev = (r.get("severity") or "unknown").lower()
        by_severity[sev].append(r)

    # Build XML
    testsuites = Element("testsuites")
    testsuites.set("name", f"VulnThree Scan #{scan_id}")
    testsuites.set("tests", str(len(results)))
    testsuites.set("failures", str(len(results)))
    testsuites.set("timestamp", datetime.utcnow().isoformat() + "Z")

    for severity in ("critical", "high", "medium", "low", "unknown"):
        vulns = by_severity.get(severity, [])
        if not vulns:
            continue

        testsuite = SubElement(testsuites, "testsuite")
        testsuite.set("name", f"severity-{severity}")
        testsuite.set("tests", str(len(vulns)))
        testsuite.set("failures", str(len(vulns)))
        testsuite.set("package", f"vulnthree.scan.{scan_id}")

        for v in vulns:
            vuln_id = v.get("vuln_id") or "UNKNOWN"
            package_name = v.get("package_name") or "unknown"
            package_version = v.get("package_version") or ""
            summary = v.get("summary") or "No description available."
            cvss = v.get("cvss_score")
            source = v.get("source") or ""

            testcase = SubElement(testsuite, "testcase")
            testcase.set("name", f"{vuln_id} in {package_name}")
            testcase.set("classname", f"vulnthree.{severity}.{package_name}")

            failure = SubElement(testcase, "failure")
            failure.set("message", f"{severity.upper()}: {vuln_id}")
            failure.set("type", f"vulnerability-{severity}")

            detail_lines = [
                f"Vulnerability: {vuln_id}",
                f"Package: {package_name}=={package_version}",
                f"Severity: {severity.upper()}",
                f"CVSS Score: {cvss if cvss else 'N/A'}",
                f"Source: {source}",
                f"Summary: {summary}",
            ]
            failure.text = "\n".join(detail_lines)

    # Pretty-print XML
    raw_xml = tostring(testsuites, encoding="unicode", xml_declaration=False)
    dom = parseString(f'<?xml version="1.0" encoding="UTF-8"?>\n{raw_xml}')
    return dom.toprettyxml(indent="  ", encoding=None)

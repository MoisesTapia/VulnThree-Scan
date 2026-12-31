"""PDF report generator using WeasyPrint.

Renders an HTML template to PDF with header, summary table,
severity breakdown, and detailed vulnerability findings.
"""

from datetime import datetime
from html import escape
from typing import BinaryIO, Union


_PDF_CSS = """
@page { size: A4; margin: 2cm; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1a1a2e; font-size: 11px; line-height: 1.4; }
h1 { color: #1a1a2e; font-size: 22px; border-bottom: 3px solid #00d4ff; padding-bottom: 8px; }
h2 { color: #16213e; font-size: 16px; margin-top: 24px; }
.meta { color: #666; font-size: 10px; margin-bottom: 16px; }
.summary-grid { display: flex; gap: 12px; margin: 16px 0; }
.summary-card { flex: 1; border: 1px solid #ddd; border-radius: 6px; padding: 12px; text-align: center; }
.summary-card .count { font-size: 24px; font-weight: bold; }
.critical .count { color: #dc2626; }
.high .count { color: #ea580c; }
.medium .count { color: #d97706; }
.low .count { color: #16a34a; }
table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 10px; }
th, td { padding: 6px 8px; text-align: left; border: 1px solid #ddd; }
th { background: #f3f4f6; font-weight: 600; }
.severity-badge { display: inline-block; padding: 1px 6px; border-radius: 3px; font-size: 9px; font-weight: bold; text-transform: uppercase; color: #fff; }
.severity-critical { background: #dc2626; }
.severity-high { background: #ea580c; }
.severity-medium { background: #d97706; }
.severity-low { background: #16a34a; }
.severity-unknown { background: #6b7280; }
.footer { margin-top: 30px; padding-top: 10px; border-top: 1px solid #ddd; color: #999; font-size: 9px; text-align: center; }
"""


def _severity_class(severity: str | None) -> str:
    if not severity:
        return "severity-unknown"
    s = severity.lower()
    if s == "critical":
        return "severity-critical"
    if s == "high":
        return "severity-high"
    if s in ("medium", "moderate"):
        return "severity-medium"
    if s == "low":
        return "severity-low"
    return "severity-unknown"


def _build_html(scan_data: dict) -> str:
    """Build the HTML that will be converted to PDF."""
    generated_at = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    scan_id = scan_data["scan_id"]
    results = scan_data["results"]
    status = scan_data.get("status", "unverified")
    empty_message = ("No vulnerabilities found." if status == "completed" and scan_data.get("coverage")
                     else "Scan incomplete or unverified; absence of vulnerabilities cannot be confirmed.")
    coverage_rows = "".join(
        f"<tr><td>{escape(item.get('package_name') or 'unknown')}</td>"
        f"<td>{escape(item.get('source') or 'unknown')}</td>"
        f"<td>{escape(item.get('status') or 'unknown')}</td>"
        f"<td>{escape(item.get('error') or '')}</td></tr>"
        for item in (scan_data.get("coverage") or [])
    )

    vuln_rows = ""
    for r in results:
        sev = r.get("severity") or "unknown"
        badge_cls = _severity_class(sev)
        vuln_rows += (
            f"<tr>"
            f"<td>{escape(r.get('vuln_id') or 'N/A')}</td>"
            f"<td>{escape(r.get('package_name') or '')}</td>"
            f"<td>{escape(r.get('package_version') or '')}</td>"
            f'<td><span class="severity-badge {badge_cls}">{escape(sev)}</span></td>'
            f"<td>{r['cvss_score'] if r.get('cvss_score') is not None else 'N/A'}</td>"
            f"<td>{escape(r.get('source') or '')}</td>"
            f"<td>{escape(r.get('summary') or '')}</td>"
            f"</tr>\n"
        )

    return f"""<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><style>{_PDF_CSS}</style></head>
<body>
<h1>VulnThree Vulnerability Report</h1>
<p class="meta">Scan #{scan_id} &middot; Generated {generated_at}</p>

<div class="summary-grid">
  <div class="summary-card critical"><div class="count">{scan_data['critical_count']}</div><div>Critical</div></div>
  <div class="summary-card high"><div class="count">{scan_data['high_count']}</div><div>High</div></div>
  <div class="summary-card medium"><div class="count">{scan_data['medium_count']}</div><div>Medium</div></div>
  <div class="summary-card low"><div class="count">{scan_data['low_count']}</div><div>Low</div></div>
</div>

<h2>Scan Summary</h2>
<table>
<tr><th>Packages Scanned</th><td>{scan_data['total_packages']}</td></tr>
<tr><th>Total Vulnerabilities</th><td>{scan_data['total_vulnerabilities']}</td></tr>
<tr><th>Scan Type</th><td>{escape(scan_data['scan_type'] or '')}</td></tr>
<tr><th>Status</th><td>{escape(status)}</td></tr>
<tr><th>Started</th><td>{scan_data['started_at'] or 'N/A'}</td></tr>
<tr><th>Completed</th><td>{scan_data['completed_at'] or 'N/A'}</td></tr>
</table>

<h2>Source Coverage</h2>
<table><thead><tr><th>Package</th><th>Source</th><th>Status</th><th>Error</th></tr></thead>
<tbody>{coverage_rows or '<tr><td colspan="4">Coverage unavailable.</td></tr>'}</tbody></table>

<h2>Vulnerability Details</h2>
<table>
<thead>
<tr><th>Vuln ID</th><th>Package</th><th>Version</th><th>Severity</th><th>CVSS</th><th>Source</th><th>Summary</th></tr>
</thead>
<tbody>
{vuln_rows if vuln_rows else f'<tr><td colspan="7">{escape(empty_message)}</td></tr>'}
</tbody>
</table>

<div class="footer">Generated by VulnThree &middot; {generated_at}</div>
</body>
</html>"""


def generate_pdf_report(scan_data: dict, output_path: Union[str, BinaryIO]) -> None:
    """Generate a PDF report and write it to the given path or stream.

    Args:
        scan_data: Dictionary with scan metadata and results.
        output_path: File path or binary stream where the PDF will be written.
    """
    from weasyprint import HTML

    html_content = _build_html(scan_data)
    HTML(string=html_content).write_pdf(output_path)

"""Standalone HTML report generator.

Produces a self-contained HTML file with embedded dark theme CSS,
suitable for sharing via email or viewing offline.
"""

from datetime import datetime
from html import escape


_CSS = """
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #1a1a2e; color: #e0e0e0; margin: 0; padding: 20px; }
.container { max-width: 1000px; margin: 0 auto; }
h1 { color: #00d4ff; border-bottom: 2px solid #00d4ff; padding-bottom: 10px; }
h2 { color: #a0c4ff; margin-top: 30px; }
.summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 20px 0; }
.summary-card { background: #16213e; border-radius: 8px; padding: 16px; text-align: center; }
.summary-card .count { font-size: 2em; font-weight: bold; }
.critical .count { color: #ff4757; }
.high .count { color: #ff6b35; }
.medium .count { color: #ffa502; }
.low .count { color: #2ed573; }
table { width: 100%; border-collapse: collapse; margin-top: 16px; }
th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #2a2a4a; }
th { background: #16213e; color: #00d4ff; font-weight: 600; }
tr:hover { background: #1f2b47; }
.severity-badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.8em; font-weight: bold; text-transform: uppercase; }
.severity-critical { background: #ff4757; color: #fff; }
.severity-high { background: #ff6b35; color: #fff; }
.severity-medium { background: #ffa502; color: #1a1a2e; }
.severity-low { background: #2ed573; color: #1a1a2e; }
.severity-unknown { background: #6b7280; color: #fff; }
.meta { color: #888; font-size: 0.9em; margin-bottom: 20px; }
.footer { margin-top: 40px; padding-top: 16px; border-top: 1px solid #2a2a4a; color: #666; font-size: 0.8em; text-align: center; }
"""


def _severity_class(severity: str | None) -> str:
    """Return CSS class name for a severity level."""
    if not severity:
        return "severity-unknown"
    s = severity.lower()
    if s in ("critical",):
        return "severity-critical"
    if s in ("high",):
        return "severity-high"
    if s in ("medium", "moderate"):
        return "severity-medium"
    if s == "low":
        return "severity-low"
    return "severity-unknown"


def generate_html_report(scan_data: dict) -> str:
    """Generate a standalone HTML report string.

    Args:
        scan_data: Dictionary with scan metadata and results.

    Returns:
        Complete HTML document as a string.
    """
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

    # Build vulnerability rows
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

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>VulnThree Scan Report #{scan_id}</title>
<style>{_CSS}</style>
</head>
<body>
<div class="container">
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
</div>
</body>
</html>"""
    return html

"""Report generation routes."""

import json
import os
import tempfile
from datetime import datetime

from flask import current_app, jsonify, request, send_file, abort
from flask_login import login_required, current_user

from web.extensions import db
from web.models.report import Report
from web.models.scan import Scan, ScanResult
from web.reports import reports_bp
from web.reports.json_generator import generate_json_report
from web.reports.html_generator import generate_html_report


def _get_scan_or_404(scan_id: int) -> Scan:
    """Retrieve a scan by ID or abort with 404."""
    scan = Scan.query.get(scan_id)
    if scan is None:
        abort(404, description="Scan not found.")
    return scan


def _get_scan_data(scan: Scan) -> dict:
    """Build a serializable dict from scan and its results."""
    results = ScanResult.query.filter_by(scan_id=scan.id).all()
    return {
        "scan_id": scan.id,
        "scan_type": scan.scan_type,
        "status": scan.status,
        "packages_input": scan.packages_input,
        "total_packages": scan.total_packages,
        "total_vulnerabilities": scan.total_vulnerabilities,
        "critical_count": scan.critical_count,
        "high_count": scan.high_count,
        "medium_count": scan.medium_count,
        "low_count": scan.low_count,
        "source": scan.source,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
        "results": [
            {
                "package_name": r.package_name,
                "package_version": r.package_version,
                "source": r.source,
                "vuln_id": r.vuln_id,
                "severity": r.severity,
                "cvss_score": float(r.cvss_score) if r.cvss_score else None,
                "summary": r.summary,
                "details": r.details,
            }
            for r in results
        ],
    }


def _store_report_metadata(scan_id: int, fmt: str, file_path: str, file_size: int) -> Report:
    """Create a Report record in the database."""
    user_id = current_user.id if current_user.is_authenticated else None
    report = Report(
        scan_id=scan_id,
        format=fmt,
        file_path=file_path,
        file_size=file_size,
        generated_by=user_id,
    )
    db.session.add(report)
    db.session.commit()
    return report


@reports_bp.route("/scan/<int:scan_id>/json", methods=["GET"])
@login_required
def download_json(scan_id: int):
    """Generate and download a JSON report for a scan."""
    scan = _get_scan_or_404(scan_id)
    scan_data = _get_scan_data(scan)
    content = generate_json_report(scan_data)

    # Write to temp file
    tmp = tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", prefix=f"vulnthree_scan_{scan_id}_", delete=False
    )
    tmp.write(content)
    tmp.close()
    file_size = os.path.getsize(tmp.name)

    _store_report_metadata(scan_id, "json", tmp.name, file_size)

    return send_file(
        tmp.name,
        mimetype="application/json",
        as_attachment=True,
        download_name=f"vulnthree_scan_{scan_id}.json",
    )


@reports_bp.route("/scan/<int:scan_id>/html", methods=["GET"])
@login_required
def download_html(scan_id: int):
    """Generate and download a standalone HTML report for a scan."""
    scan = _get_scan_or_404(scan_id)
    scan_data = _get_scan_data(scan)
    content = generate_html_report(scan_data)

    tmp = tempfile.NamedTemporaryFile(
        mode="w", suffix=".html", prefix=f"vulnthree_scan_{scan_id}_", delete=False
    )
    tmp.write(content)
    tmp.close()
    file_size = os.path.getsize(tmp.name)

    _store_report_metadata(scan_id, "html", tmp.name, file_size)

    return send_file(
        tmp.name,
        mimetype="text/html",
        as_attachment=True,
        download_name=f"vulnthree_scan_{scan_id}.html",
    )


@reports_bp.route("/scan/<int:scan_id>/pdf", methods=["GET"])
@login_required
def download_pdf(scan_id: int):
    """Generate and download a PDF report for a scan."""
    from web.reports.pdf_generator import generate_pdf_report

    scan = _get_scan_or_404(scan_id)
    scan_data = _get_scan_data(scan)

    tmp_path = tempfile.mktemp(suffix=".pdf", prefix=f"vulnthree_scan_{scan_id}_")
    generate_pdf_report(scan_data, tmp_path)
    file_size = os.path.getsize(tmp_path)

    _store_report_metadata(scan_id, "pdf", tmp_path, file_size)

    return send_file(
        tmp_path,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"vulnthree_scan_{scan_id}.pdf",
    )


@reports_bp.route("/scan/<int:scan_id>/sarif", methods=["GET"])
@login_required
def download_sarif(scan_id: int):
    """Generate and download a SARIF report for a scan."""
    from web.reports.sarif_generator import generate_sarif_report

    scan = _get_scan_or_404(scan_id)
    scan_data = _get_scan_data(scan)
    content = generate_sarif_report(scan_data)

    tmp = tempfile.NamedTemporaryFile(
        mode="w", suffix=".sarif.json", prefix=f"vulnthree_scan_{scan_id}_", delete=False
    )
    tmp.write(content)
    tmp.close()
    file_size = os.path.getsize(tmp.name)

    _store_report_metadata(scan_id, "sarif", tmp.name, file_size)

    return send_file(
        tmp.name,
        mimetype="application/json",
        as_attachment=True,
        download_name=f"vulnthree_scan_{scan_id}.sarif.json",
    )


@reports_bp.route("/scan/<int:scan_id>/junit", methods=["GET"])
@login_required
def download_junit(scan_id: int):
    """Generate and download a JUnit XML report for a scan."""
    from web.reports.junit_generator import generate_junit_report

    scan = _get_scan_or_404(scan_id)
    scan_data = _get_scan_data(scan)
    content = generate_junit_report(scan_data)

    tmp = tempfile.NamedTemporaryFile(
        mode="w", suffix=".xml", prefix=f"vulnthree_scan_{scan_id}_", delete=False
    )
    tmp.write(content)
    tmp.close()
    file_size = os.path.getsize(tmp.name)

    _store_report_metadata(scan_id, "junit", tmp.name, file_size)

    return send_file(
        tmp.name,
        mimetype="application/xml",
        as_attachment=True,
        download_name=f"vulnthree_scan_{scan_id}_junit.xml",
    )

"""Generate ephemeral reports for both web and API downloads."""

import tempfile

from flask import request, send_file

from web.extensions import db
from web.models.report import Report
from web.models.scan import ScanResult
from web.security import audit_log


def scan_report_data(scan):
    results = ScanResult.query.filter_by(scan_id=scan.id).all()
    return {
        "scan_id": scan.id,
        "scan_type": scan.scan_type,
        "status": scan.effective_status,
        "coverage": scan.coverage,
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
                "cvss_score": float(r.cvss_score) if r.cvss_score is not None else None,
                "summary": r.summary,
                "details": r.details,
            }
            for r in results
        ],
    }


def report_download(scan, fmt, user_id):
    details = f"scan_id={scan.id} format={fmt!r} channel={request.blueprint}"
    try:
        response = _prepare_report_download(scan, fmt, user_id)
    except Exception:
        audit_log("report_prepare_failed", details, success=False)
        raise
    audit_log("report_prepared", f"{details} bytes={response.content_length}")
    return response


def _prepare_report_download(scan, fmt, user_id):
    data = scan_report_data(scan)
    if fmt == "json":
        from web.reports.json_generator import generate_json_report
        generate = generate_json_report
        mimetype, extension = "application/json", ".json"
    elif fmt == "html":
        from web.reports.html_generator import generate_html_report
        generate = generate_html_report
        mimetype, extension = "text/html", ".html"
    elif fmt == "sarif":
        from web.reports.sarif_generator import generate_sarif_report
        generate = generate_sarif_report
        mimetype, extension = "application/json", ".sarif.json"
    elif fmt == "junit":
        from web.reports.junit_generator import generate_junit_report
        generate = generate_junit_report
        mimetype, extension = "application/xml", "_junit.xml"
    elif fmt == "pdf":
        from web.reports.pdf_generator import generate_pdf_report
        generate = None
        mimetype, extension = "application/pdf", ".pdf"
    else:
        raise ValueError(f"Unsupported report format: {fmt}")

    stream = tempfile.TemporaryFile(mode="w+b")
    try:
        if generate is None:
            generate_pdf_report(data, stream)
        else:
            stream.write(generate(data).encode("utf-8"))
        size = stream.tell()
        stream.seek(0)
        response = send_file(
            stream, mimetype=mimetype, as_attachment=True,
            download_name=f"vulnthree_scan_{scan.id}{extension}",
        )
        response.content_length = size
        response.call_on_close(stream.close)
        db.session.add(Report(
            scan_id=scan.id, format=fmt, file_path=None,
            file_size=size, generated_by=user_id,
        ))
        db.session.commit()
        return response
    except Exception:
        stream.close()
        raise

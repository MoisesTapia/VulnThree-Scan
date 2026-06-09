"""API v1 routes for CI/CD integration.

Endpoints:
  POST /api/v1/scans         — create scan from packages/requirements
  POST /api/v1/scans/push    — accept pre-computed results from CLI
  GET  /api/v1/scans         — list scans (paginated)
  GET  /api/v1/scans/:id     — get scan status and results
  GET  /api/v1/scans/:id/report/:format — download report
  GET  /api/v1/health        — health check
"""

import os
import tempfile
from datetime import datetime

from flask import g, jsonify, request, send_file
from sqlalchemy import desc

from web.api import api_bp
from web.auth.decorators import api_token_required
from web.extensions import db, limiter
from web.models.report import Report
from web.models.scan import Scan, ScanResult
from web.scans.tasks import (
    execute_single_scan,
    execute_requirements_scan,
    _normalize_severity,
    _extract_cvss_score,
    _update_severity_counts,
)


# ---------------------------------------------------------------------------
# Rate limiting: 60 requests/min per API token
# ---------------------------------------------------------------------------

def _rate_limit_key():
    """Use the API token id as the rate limit key."""
    token = getattr(g, "api_token", None)
    if token:
        return f"api_token:{token.id}"
    return request.remote_addr


_api_rate_limit = "60/minute"


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


@api_bp.route("/health")
def health():
    """Health check endpoint (no auth required)."""
    return jsonify({"status": "ok"}), 200


# ---------------------------------------------------------------------------
# Create Scan
# ---------------------------------------------------------------------------


@api_bp.route("/scans", methods=["POST"])
@api_token_required
@limiter.limit(_api_rate_limit, key_func=_rate_limit_key)
def create_scan():
    """Create and execute a new vulnerability scan.

    Accepts JSON body with either:
      {"packages": ["flask==2.2.5", "requests"]}
    or:
      {"requirements": "flask==2.2.5\\nrequests==2.31.0"}

    Returns the completed scan object with results.
    """
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Request body must be valid JSON."}), 400

    packages = data.get("packages")
    requirements = data.get("requirements")

    if not packages and not requirements:
        return jsonify({
            "error": "Provide either 'packages' (list) or 'requirements' (string)."
        }), 400

    user = g.api_user

    if requirements:
        # Requirements-based scan
        scan = Scan(
            user_id=user.id,
            scan_type="requirements",
            packages_input=requirements,
            source="api",
            status="pending",
        )
        db.session.add(scan)
        db.session.commit()

        try:
            execute_requirements_scan(scan, requirements)
        except Exception as e:
            return jsonify({
                "error": f"Scan failed: {str(e)}",
                "scan_id": scan.id,
            }), 500
    else:
        # Package list scan
        if not isinstance(packages, list) or not packages:
            return jsonify({"error": "'packages' must be a non-empty list."}), 400

        packages_input = "\n".join(packages)
        scan = Scan(
            user_id=user.id,
            scan_type="requirements",
            packages_input=packages_input,
            source="api",
            status="pending",
        )
        db.session.add(scan)
        db.session.commit()

        try:
            execute_requirements_scan(scan, packages_input)
        except Exception as e:
            return jsonify({
                "error": f"Scan failed: {str(e)}",
                "scan_id": scan.id,
            }), 500

    return jsonify(_serialize_scan_full(scan)), 201


# ---------------------------------------------------------------------------
# Push Pre-computed Results
# ---------------------------------------------------------------------------


@api_bp.route("/scans/push", methods=["POST"])
@api_token_required
@limiter.limit(_api_rate_limit, key_func=_rate_limit_key)
def push_scan():
    """Accept pre-computed scan results from the CLI.

    Expects JSON:
    {
      "packages_input": "flask==2.2.5\\nrequests",
      "results": [
        {
          "package_name": "flask",
          "package_version": "2.2.5",
          "source": "osv",
          "vuln_id": "GHSA-...",
          "severity": "high",
          "cvss_score": 7.5,
          "summary": "..."
        }
      ],
      "ci_metadata": {"ci": "github_actions", "branch": "main", "commit": "abc123"}
    }
    """
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Request body must be valid JSON."}), 400

    results = data.get("results")
    if results is None:
        return jsonify({"error": "'results' field is required."}), 400

    if not isinstance(results, list):
        return jsonify({"error": "'results' must be a list."}), 400

    user = g.api_user
    packages_input = data.get("packages_input", "")
    ci_metadata = data.get("ci_metadata")

    # Determine unique packages
    package_names = set()
    for r in results:
        pkg = r.get("package_name")
        if pkg:
            package_names.add(pkg)

    scan = Scan(
        user_id=user.id,
        scan_type="push",
        packages_input=packages_input,
        source="cli",
        status="running",
        started_at=datetime.utcnow(),
        ci_metadata=ci_metadata,
        total_packages=len(package_names),
    )
    db.session.add(scan)
    db.session.commit()

    # Store individual results
    for r in results:
        severity = _normalize_severity(r.get("severity"))
        cvss = r.get("cvss_score")
        if cvss is not None:
            try:
                cvss = float(cvss)
            except (ValueError, TypeError):
                cvss = None

        scan_result = ScanResult(
            scan_id=scan.id,
            package_name=r.get("package_name", "unknown"),
            package_version=r.get("package_version"),
            source=r.get("source", "unknown"),
            vuln_id=r.get("vuln_id"),
            severity=severity,
            cvss_score=cvss,
            summary=r.get("summary", ""),
            details=r.get("details"),
        )
        db.session.add(scan_result)

    db.session.flush()

    # Update counts
    _update_severity_counts(scan)
    scan.status = "completed"
    scan.completed_at = datetime.utcnow()
    db.session.commit()

    return jsonify(_serialize_scan_full(scan)), 201


# ---------------------------------------------------------------------------
# Lambda Layer Upload (API)
# ---------------------------------------------------------------------------


@api_bp.route("/scans/lambda-layer", methods=["POST"])
@api_token_required
@limiter.limit(_api_rate_limit, key_func=_rate_limit_key)
def api_scan_lambda_layer():
    """Upload and scan a Lambda Layer ZIP file via API.

    Accepts multipart form with 'file' field containing the ZIP.
    """
    from web.scans.lambda_layer import extract_requirements_from_layer

    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "No file uploaded."}), 400

    if not uploaded.filename.lower().endswith(".zip"):
        return jsonify({"error": "File must be a .zip archive."}), 400

    user = g.api_user
    tmp = tempfile.NamedTemporaryFile(suffix=".zip", delete=False)
    try:
        uploaded.save(tmp.name)
        tmp.close()

        requirements_content = extract_requirements_from_layer(tmp.name)
        if not requirements_content.strip():
            return jsonify({"error": "No Python packages found in the Lambda Layer ZIP."}), 400

        scan = Scan(
            user_id=user.id,
            scan_type="lambda_layer",
            packages_input=requirements_content,
            source="api",
            status="pending",
        )
        db.session.add(scan)
        db.session.commit()

        try:
            execute_requirements_scan(scan, requirements_content)
        except Exception as e:
            return jsonify({"error": f"Scan failed: {str(e)}", "scan_id": scan.id}), 500

        return jsonify(_serialize_scan_full(scan)), 201

    finally:
        os.unlink(tmp.name)


# ---------------------------------------------------------------------------
# List Scans
# ---------------------------------------------------------------------------


@api_bp.route("/scans", methods=["GET"])
@api_token_required
@limiter.limit(_api_rate_limit, key_func=_rate_limit_key)
def list_scans():
    """List scans with pagination.

    Query params:
      page (int, default 1)
      per_page (int, default 25, max 100)
    """
    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 25, type=int), 100)

    pagination = (
        Scan.query
        .order_by(desc(Scan.created_at))
        .paginate(page=page, per_page=per_page, error_out=False)
    )

    scans = [_serialize_scan_summary(s) for s in pagination.items]

    return jsonify({
        "scans": scans,
        "page": pagination.page,
        "pages": pagination.pages,
        "total": pagination.total,
        "has_next": pagination.has_next,
        "has_prev": pagination.has_prev,
    }), 200


# ---------------------------------------------------------------------------
# Get Scan
# ---------------------------------------------------------------------------


@api_bp.route("/scans/<int:scan_id>", methods=["GET"])
@api_token_required
@limiter.limit(_api_rate_limit, key_func=_rate_limit_key)
def get_scan(scan_id: int):
    """Get scan status and results."""
    scan = Scan.query.get(scan_id)
    if scan is None:
        return jsonify({"error": "Scan not found."}), 404

    return jsonify(_serialize_scan_full(scan)), 200


# ---------------------------------------------------------------------------
# Download Report
# ---------------------------------------------------------------------------


@api_bp.route("/scans/<int:scan_id>/report/<string:fmt>", methods=["GET"])
@api_token_required
@limiter.limit(_api_rate_limit, key_func=_rate_limit_key)
def get_report(scan_id: int, fmt: str):
    """Generate and download a report for a scan.

    Supported formats: json, html, pdf, sarif, junit
    """
    valid_formats = ("json", "html", "pdf", "sarif", "junit")
    if fmt not in valid_formats:
        return jsonify({
            "error": f"Invalid format '{fmt}'. Must be one of: {', '.join(valid_formats)}"
        }), 400

    scan = Scan.query.get(scan_id)
    if scan is None:
        return jsonify({"error": "Scan not found."}), 404

    scan_data = _get_scan_data(scan)

    if fmt == "json":
        from web.reports.json_generator import generate_json_report
        content = generate_json_report(scan_data)
        tmp = tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", prefix=f"vulnthree_scan_{scan_id}_", delete=False
        )
        tmp.write(content)
        tmp.close()
        mimetype = "application/json"
        download_name = f"vulnthree_scan_{scan_id}.json"

    elif fmt == "html":
        from web.reports.html_generator import generate_html_report
        content = generate_html_report(scan_data)
        tmp = tempfile.NamedTemporaryFile(
            mode="w", suffix=".html", prefix=f"vulnthree_scan_{scan_id}_", delete=False
        )
        tmp.write(content)
        tmp.close()
        mimetype = "text/html"
        download_name = f"vulnthree_scan_{scan_id}.html"

    elif fmt == "pdf":
        from web.reports.pdf_generator import generate_pdf_report
        tmp_path = tempfile.mktemp(suffix=".pdf", prefix=f"vulnthree_scan_{scan_id}_")
        generate_pdf_report(scan_data, tmp_path)
        file_size = os.path.getsize(tmp_path)
        _store_report_metadata(scan_id, fmt, tmp_path, file_size)
        return send_file(
            tmp_path,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"vulnthree_scan_{scan_id}.pdf",
        )

    elif fmt == "sarif":
        from web.reports.sarif_generator import generate_sarif_report
        content = generate_sarif_report(scan_data)
        tmp = tempfile.NamedTemporaryFile(
            mode="w", suffix=".sarif.json", prefix=f"vulnthree_scan_{scan_id}_", delete=False
        )
        tmp.write(content)
        tmp.close()
        mimetype = "application/json"
        download_name = f"vulnthree_scan_{scan_id}.sarif.json"

    elif fmt == "junit":
        from web.reports.junit_generator import generate_junit_report
        content = generate_junit_report(scan_data)
        tmp = tempfile.NamedTemporaryFile(
            mode="w", suffix=".xml", prefix=f"vulnthree_scan_{scan_id}_", delete=False
        )
        tmp.write(content)
        tmp.close()
        mimetype = "application/xml"
        download_name = f"vulnthree_scan_{scan_id}_junit.xml"

    file_size = os.path.getsize(tmp.name)
    _store_report_metadata(scan_id, fmt, tmp.name, file_size)

    return send_file(
        tmp.name,
        mimetype=mimetype,
        as_attachment=True,
        download_name=download_name,
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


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
    user = getattr(g, "api_user", None)
    user_id = user.id if user else None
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


def _serialize_scan_full(scan: Scan) -> dict:
    """Full scan serialization including results."""
    results = ScanResult.query.filter_by(scan_id=scan.id).all()
    return {
        "id": scan.id,
        "user_id": scan.user_id,
        "scan_type": scan.scan_type,
        "packages_input": scan.packages_input,
        "total_packages": scan.total_packages,
        "total_vulnerabilities": scan.total_vulnerabilities,
        "critical_count": scan.critical_count,
        "high_count": scan.high_count,
        "medium_count": scan.medium_count,
        "low_count": scan.low_count,
        "status": scan.status,
        "source": scan.source,
        "ci_metadata": scan.ci_metadata,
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
            }
            for r in results
        ],
    }


def _serialize_scan_summary(scan: Scan) -> dict:
    """Lightweight scan serialization for list endpoints."""
    return {
        "id": scan.id,
        "scan_type": scan.scan_type,
        "total_packages": scan.total_packages,
        "total_vulnerabilities": scan.total_vulnerabilities,
        "critical_count": scan.critical_count,
        "high_count": scan.high_count,
        "medium_count": scan.medium_count,
        "low_count": scan.low_count,
        "status": scan.status,
        "source": scan.source,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    }

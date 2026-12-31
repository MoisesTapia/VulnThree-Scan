"""API v1 routes for CI/CD integration.

Endpoints:
  POST /api/v1/scans         — create scan from packages/requirements
  POST /api/v1/scans/composer — upload and scan a Composer lockfile
  POST /api/v1/scans/push    — accept pre-computed results from CLI
  GET  /api/v1/scans         — list scans (paginated)
  GET  /api/v1/scans/:id     — get scan status and results
  GET  /api/v1/scans/:id/report/:format — download report
  GET  /api/v1/health        — health check
"""

import os
import tempfile
from datetime import datetime

import requests
from flask import current_app, g, jsonify, request, url_for
from sqlalchemy import desc

from web.api import api_bp
from web.auth.decorators import api_token_required
from web.extensions import db, limiter
from web.models.scan import Scan, ScanResult
from web.models.inspector import InspectorSync
from web.security import (
    MAX_REQUIREMENTS_LENGTH, MAX_REQUIREMENTS_LINES,
    validate_requirements_content, validate_upload_file,
)
from core.requirements import parse_pinned_requirements
from core.scan_contract import coverage_status
from packaging.utils import canonicalize_name
from web.scans.tasks import (
    execute_single_scan,
    execute_requirements_scan,
    execute_composer_scan,
    _normalize_severity,
    _extract_cvss_score,
    _update_severity_counts,
)
from web.scans.jobs import QueueUnavailable, enqueue_scan, request_cancel
from web.inspector.service import queue_sync
from web.inspector.access import authorized_account, serialize_snapshot
from web.security import audit_log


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
# Version comparisons
# ---------------------------------------------------------------------------


@api_bp.route("/versions/compare", methods=["POST"])
@api_token_required("write")
@limiter.limit("10/minute", key_func=_rate_limit_key)
def compare_versions():
    """Compare explicit versions or recent stable PyPI candidates."""
    from core.version_comparison import compare_versions as compare, latest_pypi_versions

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400
    package = data.get("package")
    current = data.get("current_version")
    recommend = data.get("recommend", False)
    targets = data.get("target_versions")
    if not isinstance(recommend, bool):
        return jsonify({"error": "'recommend' must be a boolean."}), 400
    if recommend == (targets is not None):
        return jsonify({"error": "Provide target_versions or set recommend to true, not both."}), 400
    try:
        if recommend:
            targets = latest_pypi_versions(package, current)
            if not targets:
                return jsonify({"error": "No newer stable PyPI versions found."}), 404
        comparison = compare(package, current, targets)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except requests.RequestException as exc:
        current_app.logger.warning("Version comparison provider request failed: %s", type(exc).__name__)
        return jsonify({"error": "Version comparison provider request failed."}), 502
    return jsonify(comparison), 200


# ---------------------------------------------------------------------------
# AWS Inspector snapshots
# ---------------------------------------------------------------------------


@api_bp.route("/inspector/syncs", methods=["GET"])
@api_token_required("read")
@limiter.limit(_api_rate_limit, key_func=_rate_limit_key)
def list_inspector_syncs():
    account, grants = authorized_account(g.api_project_id, request.args.get("account_id", ""))
    try:
        page = int(request.args.get("page", "1"))
        per_page = int(request.args.get("per_page", "20"))
    except ValueError:
        return jsonify({"error": "Invalid pagination."}), 400
    if not 1 <= page <= 10000 or not 1 <= per_page <= 100:
        return jsonify({"error": "Invalid pagination; per_page must be between 1 and 100."}), 400
    pagination = (InspectorSync.query.filter_by(aws_account_id=account.id)
                  .order_by(InspectorSync.created_at.desc(), InspectorSync.id.desc())
                  .paginate(page=page, per_page=per_page, error_out=False))
    return jsonify({
        "syncs": [serialize_snapshot(sync, account, grants) for sync in pagination.items],
        "page": pagination.page, "per_page": pagination.per_page,
        "total": pagination.total, "pages": pagination.pages,
    }), 200


@api_bp.route("/inspector/syncs", methods=["POST"])
@api_token_required("write")
@limiter.limit("10/hour", key_func=_rate_limit_key)
def create_inspector_sync():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Provide the account ID."}), 400
    account, grants = authorized_account(g.api_project_id, data.get("account_id"))
    sync = queue_sync(account, requested_by=g.api_user.id)
    audit_log("inspector_sync_requested", f"sync_id={sync.id}")
    response = jsonify(serialize_snapshot(sync, account, grants))
    response.headers["Location"] = url_for("api.get_inspector_sync", sync_id=sync.id)
    return response, 202


@api_bp.route("/inspector/syncs/<int:sync_id>", methods=["GET"])
@api_token_required("read")
@limiter.limit(_api_rate_limit, key_func=_rate_limit_key)
def get_inspector_sync(sync_id):
    sync = InspectorSync.query.filter_by(id=sync_id).first()
    if sync is None:
        return jsonify({"error": "Inspector synchronization not found."}), 404
    account, grants = authorized_account(g.api_project_id, sync.aws_account_id)
    return jsonify(serialize_snapshot(sync, account, grants, include_data=True)), 200


# ---------------------------------------------------------------------------
# Create Scan
# ---------------------------------------------------------------------------


@api_bp.route("/scans", methods=["POST"])
@api_token_required("write")
@limiter.limit(_api_rate_limit, key_func=_rate_limit_key)
def create_scan():
    """Create and execute a new vulnerability scan.

    Accepts JSON body with either:
      {"packages": ["flask==2.2.5", "requests==2.31.0"]}
    or:
      {"requirements": "flask==2.2.5\\nrequests==2.31.0"}

    Returns the completed scan object with results.
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data:
        return jsonify({"error": "Request body must be valid JSON."}), 400
    async_requested = data.get("async", False)
    if not isinstance(async_requested, bool):
        return jsonify({"error": "'async' must be a boolean."}), 400

    has_packages = "packages" in data
    has_requirements = "requirements" in data
    if not has_packages and not has_requirements:
        return jsonify({
            "error": "Provide either 'packages' (list) or 'requirements' (string)."
        }), 400
    if has_requirements and has_packages:
        return jsonify({"error": "Provide packages or requirements, not both."}), 400
    if has_packages:
        packages = data["packages"]
        if (not isinstance(packages, list) or not packages
                or not all(isinstance(item, str) for item in packages)):
            return jsonify({"error": "'packages' must be a non-empty list."}), 400
        if len(packages) > MAX_REQUIREMENTS_LINES:
            return jsonify({"error": f"Too many packages (max {MAX_REQUIREMENTS_LINES})."}), 400
        if sum(len(item) for item in packages) + len(packages) - 1 > MAX_REQUIREMENTS_LENGTH:
            return jsonify({"error": "Packages content exceeds maximum size."}), 400
        packages_input = "\n".join(packages)
    else:
        packages_input = data["requirements"]
    packages_input, validation_error = validate_requirements_content(packages_input)
    if validation_error:
        return jsonify({"error": validation_error}), 400

    scan = Scan(
        user_id=g.api_user.id,
        project_id=g.api_project_id,
        scan_type="requirements",
        packages_input=packages_input,
        source="api",
        status="pending",
    )
    if async_requested:
        try:
            enqueue_scan(scan)
        except QueueUnavailable as exc:
            db.session.rollback()
            return jsonify({"error": str(exc)}), 503
        audit_log("api_scan_started", f"scan_id={scan.id}")
        response = jsonify(_serialize_scan_full(scan))
        response.headers["Location"] = url_for("api.get_scan", scan_id=scan.id)
        return response, 202
    db.session.add(scan)
    db.session.commit()
    audit_log("api_scan_started", f"scan_id={scan.id}")
    try:
        execute_requirements_scan(scan, packages_input)
    except Exception:
        current_app.logger.exception("Scan %s failed", scan.id)
        return jsonify({"error": "Scan execution failed.", "scan_id": scan.id}), 500

    return jsonify(_serialize_scan_full(scan)), 201


# ---------------------------------------------------------------------------
# Push Pre-computed Results
# ---------------------------------------------------------------------------


@api_bp.route("/scans/composer", methods=["POST"])
@api_token_required("write")
@limiter.limit(_api_rate_limit, key_func=_rate_limit_key)
def api_scan_composer():
    """Scan a Composer lockfile uploaded without retaining its metadata."""
    from core.composer import MAX_COMPOSER_BYTES, composer_dependencies, composer_lock_snapshot, parse_composer_lock

    async_value = request.form.get("async", "false").lower()
    if async_value not in ("true", "false"):
        return jsonify({"error": "'async' must be true or false."}), 400
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "A composer.lock file is required."}), 400
    try:
        raw = uploaded.stream.read(MAX_COMPOSER_BYTES + 1)
        packages = parse_composer_lock(raw)
        dependencies = composer_dependencies(raw)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    snapshot = composer_lock_snapshot(packages, dependencies)
    scan = Scan(user_id=g.api_user.id, project_id=g.api_project_id, scan_type="composer",
                packages_input=snapshot, source="api", status="pending")
    if async_value == "true":
        try:
            enqueue_scan(scan)
        except QueueUnavailable as exc:
            db.session.rollback()
            return jsonify({"error": str(exc)}), 503
        audit_log("api_scan_started", f"scan_id={scan.id}")
        response = jsonify(_serialize_scan_full(scan))
        response.headers["Location"] = url_for("api.get_scan", scan_id=scan.id)
        return response, 202
    db.session.add(scan)
    db.session.commit()
    audit_log("api_scan_started", f"scan_id={scan.id}")
    try:
        execute_composer_scan(scan, snapshot)
    except Exception:
        current_app.logger.exception("Scan %s failed", scan.id)
        return jsonify({"error": "Scan execution failed.", "scan_id": scan.id}), 500
    return jsonify(_serialize_scan_full(scan)), 201


@api_bp.route("/scans/push", methods=["POST"])
@api_token_required("write")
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
    if not isinstance(data, dict) or not data:
        return jsonify({"error": "Request body must be valid JSON."}), 400

    results = data.get("results")
    if results is None:
        return jsonify({"error": "'results' field is required."}), 400

    if not isinstance(results, list):
        return jsonify({"error": "'results' must be a list."}), 400
    if not all(isinstance(item, dict) for item in results):
        return jsonify({"error": "Each result must be an object."}), 400

    user = g.api_user
    packages_input = data.get("packages_input", "")
    if not isinstance(packages_input, str):
        return jsonify({"error": "'packages_input' must be text."}), 400
    ecosystem = data.get("ecosystem", "pypi")
    if ecosystem not in ("pypi", "composer"):
        return jsonify({"error": "Unsupported ecosystem."}), 400
    coverage = data.get("coverage")
    composer_scopes = {}
    if ecosystem == "composer":
        from core.composer import composer_dependencies, composer_lock_snapshot, is_composer_release, parse_composer_lock

        try:
            raw = packages_input.encode("utf-8")
            packages = parse_composer_lock(raw)
            dependencies = composer_dependencies(raw)
        except (ValueError, UnicodeEncodeError) as exc:
            return jsonify({"error": str(exc)}), 400
        packages_input = composer_lock_snapshot(packages, dependencies)
        composer_scopes = {(p["name"], p["version"]): p["scope"] for p in packages}
        if coverage is None:
            return jsonify({"error": "Composer imports require coverage."}), 400
    if coverage is not None:
        if not isinstance(coverage, list) or not coverage or len(coverage) > 1500:
            return jsonify({"error": "'coverage' must be a non-empty list of at most 1500 entries."}), 400
        try:
            expected = set(composer_scopes) if ecosystem == "composer" else {
                (canonicalize_name(name), version)
                for name, version in parse_pinned_requirements(packages_input)
            }
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        observed = set()
        source_keys = set()
        for item in coverage:
            if not isinstance(item, dict):
                return jsonify({"error": "Invalid coverage entry."}), 400
            name, version, source, status, recorded_at = (
                item.get("package_name"), item.get("package_version"), item.get("source"),
                item.get("status"), item.get("recorded_at"),
            )
            if (not all(isinstance(value, str) and value for value in (name, version, source, recorded_at))
                    or status not in ("success", "failed", "partial", "skipped")
                    or (item.get("error") is not None and not isinstance(item["error"], str))):
                return jsonify({"error": "Invalid coverage entry."}), 400
            key = (name if ecosystem == "composer" else canonicalize_name(name), version)
            if ecosystem == "composer" and (
                item.get("ecosystem") != "composer" or item.get("scope") != composer_scopes.get(key)
                or source != "osv" or (not is_composer_release(version) and status != "skipped")
            ):
                return jsonify({"error": "Invalid Composer coverage."}), 400
            source_key = (key, source)
            if key not in expected or source_key in source_keys:
                return jsonify({"error": "Coverage must match the input packages without duplicate sources."}), 400
            observed.add(key)
            source_keys.add(source_key)
        if observed != expected:
            return jsonify({"error": "Coverage must include every input package."}), 400
        for result in results:
            name, version, source = (
                result.get("package_name"), result.get("package_version"), result.get("source"),
            )
            if (not all(isinstance(value, str) and value for value in (name, version, source))
                    or (((name if ecosystem == "composer" else canonicalize_name(name)), version), source)
                    not in source_keys):
                return jsonify({"error": "Every finding must match a coverage entry."}), 400
    ci_metadata = data.get("ci_metadata")

    # Determine unique packages
    package_names = set()
    for r in results:
        pkg = r.get("package_name")
        if pkg:
            package_names.add(pkg)
    if coverage:
        package_names.update(item["package_name"] for item in coverage)

    scan = Scan(
        user_id=user.id,
        project_id=g.api_project_id,
        scan_type="push",
        packages_input=packages_input,
        source="cli",
        status="running",
        started_at=datetime.utcnow(),
        ci_metadata=ci_metadata,
        coverage=coverage,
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
    scan.status = coverage_status(coverage) if coverage is not None else "partial"
    scan.completed_at = datetime.utcnow()
    db.session.commit()

    audit_log("api_scan_imported", f"scan_id={scan.id}")
    return jsonify(_serialize_scan_full(scan)), 201


# ---------------------------------------------------------------------------
# Lambda Layer Upload (API)
# ---------------------------------------------------------------------------


@api_bp.route("/scans/lambda-layer", methods=["POST"])
@api_token_required("write")
@limiter.limit(_api_rate_limit, key_func=_rate_limit_key)
def api_scan_lambda_layer():
    """Upload and scan a Lambda Layer ZIP file via API.

    Accepts multipart form with 'file' field containing the ZIP.
    """
    from web.scans.lambda_layer import extract_requirements_from_layer

    async_value = request.form.get("async", "false").lower()
    if async_value not in ("true", "false"):
        return jsonify({"error": "'async' must be true or false."}), 400
    async_requested = async_value == "true"
    uploaded = request.files.get("file")
    valid, error = validate_upload_file(uploaded)
    if not valid:
        return jsonify({"error": error}), 400

    user = g.api_user
    tmp = tempfile.NamedTemporaryFile(suffix=".zip", delete=False)
    try:
        uploaded.save(tmp.name)
        tmp.close()

        try:
            requirements_content = extract_requirements_from_layer(tmp.name)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if not requirements_content.strip():
            return jsonify({"error": "No Python packages found in the Lambda Layer ZIP."}), 400

        requirements_content, validation_error = validate_requirements_content(requirements_content)
        if validation_error:
            return jsonify({"error": validation_error}), 400

        scan = Scan(
            user_id=user.id,
            project_id=g.api_project_id,
            scan_type="lambda_layer",
            packages_input=requirements_content,
            source="api",
            status="pending",
        )
        if async_requested:
            try:
                enqueue_scan(scan)
            except QueueUnavailable as exc:
                db.session.rollback()
                return jsonify({"error": str(exc)}), 503
            audit_log("api_scan_started", f"scan_id={scan.id}")
            response = jsonify(_serialize_scan_full(scan))
            response.headers["Location"] = url_for("api.get_scan", scan_id=scan.id)
            return response, 202
        db.session.add(scan)
        db.session.commit()
        audit_log("api_scan_started", f"scan_id={scan.id}")

        try:
            execute_requirements_scan(scan, requirements_content)
        except Exception:
            current_app.logger.exception("Scan %s failed", scan.id)
            return jsonify({"error": "Scan execution failed.", "scan_id": scan.id}), 500

        return jsonify(_serialize_scan_full(scan)), 201

    finally:
        os.unlink(tmp.name)


# ---------------------------------------------------------------------------
# List Scans
# ---------------------------------------------------------------------------


@api_bp.route("/scans", methods=["GET"])
@api_token_required("read")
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
        Scan.visible_to(g.api_user).filter_by(project_id=g.api_project_id)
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
@api_token_required("read")
@limiter.limit(_api_rate_limit, key_func=_rate_limit_key)
def get_scan(scan_id: int):
    """Get scan status and results."""
    scan = Scan.visible_to(g.api_user).filter_by(id=scan_id, project_id=g.api_project_id).first()
    if scan is None:
        return jsonify({"error": "Scan not found."}), 404

    return jsonify(_serialize_scan_full(scan)), 200


@api_bp.route("/scans/<int:scan_id>/cancel", methods=["POST"])
@api_token_required("write")
@limiter.limit(_api_rate_limit, key_func=_rate_limit_key)
def cancel_scan(scan_id: int):
    scan = Scan.visible_to(g.api_user).filter_by(id=scan_id, project_id=g.api_project_id).first()
    if scan is None:
        return jsonify({"error": "Scan not found."}), 404
    if not request_cancel(scan):
        db.session.rollback()
        return jsonify({"error": "Scan is not an active asynchronous job."}), 409
    audit_log("scan_cancel_requested", f"scan_id={scan.id}")
    return jsonify(_serialize_scan_full(scan)), 202 if scan.status == "running" else 200


# ---------------------------------------------------------------------------
# Download Report
# ---------------------------------------------------------------------------


@api_bp.route("/scans/<int:scan_id>/report/<string:fmt>", methods=["GET"])
@api_token_required("read")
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

    scan = Scan.visible_to(g.api_user).filter_by(id=scan_id, project_id=g.api_project_id).first()
    if scan is None:
        return jsonify({"error": "Scan not found."}), 404

    from web.reports.service import report_download
    return report_download(scan, fmt, g.api_user.id)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _serialize_scan_full(scan: Scan) -> dict:
    """Full scan serialization including results."""
    results = ScanResult.query.filter_by(scan_id=scan.id).all()
    return {
        "id": scan.id,
        "project_id": scan.project_id,
        "user_id": scan.user_id,
        "scan_type": scan.scan_type,
        "packages_input": scan.packages_input,
        "total_packages": scan.total_packages,
        "total_vulnerabilities": scan.total_vulnerabilities,
        "critical_count": scan.critical_count,
        "high_count": scan.high_count,
        "medium_count": scan.medium_count,
        "low_count": scan.low_count,
        "status": scan.effective_status,
        "coverage": scan.coverage,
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
                "cvss_score": float(r.cvss_score) if r.cvss_score is not None else None,
                "summary": r.summary,
            }
            for r in results
        ],
    }


def _serialize_scan_summary(scan: Scan) -> dict:
    """Lightweight scan serialization for list endpoints."""
    return {
        "id": scan.id,
        "project_id": scan.project_id,
        "scan_type": scan.scan_type,
        "total_packages": scan.total_packages,
        "total_vulnerabilities": scan.total_vulnerabilities,
        "critical_count": scan.critical_count,
        "high_count": scan.high_count,
        "medium_count": scan.medium_count,
        "low_count": scan.low_count,
        "status": scan.effective_status,
        "source": scan.source,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    }

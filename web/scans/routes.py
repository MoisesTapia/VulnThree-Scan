"""Scan routes — execution, history, and detail views."""

import os
import tempfile

from flask import request, jsonify, abort, render_template
from flask_login import login_required, current_user
from sqlalchemy import desc, func

from web.scans import scans_bp
from web.extensions import db
from web.models.scan import Scan, ScanResult
from web.auth.decorators import role_required
from web.scans.tasks import execute_single_scan, execute_requirements_scan
from web.security import (
    validate_package_name,
    validate_version,
    validate_requirements_content,
    validate_upload_file,
    audit_log,
)


# ---------------------------------------------------------------------------
# Scan Execution
# ---------------------------------------------------------------------------


@scans_bp.route("/single", methods=["POST"])
@login_required
@role_required("analyst")
def scan_single():
    """Execute a single-package vulnerability scan.

    Expects JSON: {"package": "flask", "version": "2.2.5"} (version optional)
    """
    data = request.get_json(silent=True)
    if not data or not data.get("package"):
        if request.headers.get("HX-Request"):
            return render_template("partials/scan_result.html", error="Package name is required."), 400
        return jsonify({"error": "Package name is required."}), 400

    # Input validation (OWASP A06)
    package_name = validate_package_name(data["package"])
    if not package_name:
        err = "Invalid package name. Use only letters, numbers, dots, hyphens, underscores."
        if request.headers.get("HX-Request"):
            return render_template("partials/scan_result.html", error=err), 400
        return jsonify({"error": err}), 400

    package_version = None
    raw_version = data.get("version", "").strip()
    if raw_version:
        package_version = validate_version(raw_version)
        if not package_version:
            err = "Invalid version format."
            if request.headers.get("HX-Request"):
                return render_template("partials/scan_result.html", error=err), 400
            return jsonify({"error": err}), 400

    # Build packages_input string for record
    packages_input = (
        f"{package_name}=={package_version}" if package_version else package_name
    )

    audit_log("scan_single", f"package={packages_input}")

    scan = Scan(
        user_id=current_user.id,
        scan_type="single",
        packages_input=packages_input,
        source="web",
        status="pending",
    )
    db.session.add(scan)
    db.session.commit()

    try:
        execute_single_scan(scan, package_name, package_version)
    except Exception as e:
        audit_log("scan_single", f"scan_id={scan.id} error={str(e)}", success=False)
        if request.headers.get("HX-Request"):
            return render_template("partials/scan_result.html", error=f"Scan failed: {str(e)}"), 500
        return jsonify({
            "error": f"Scan failed: {str(e)}",
            "scan_id": scan.id,
        }), 500

    if request.headers.get("HX-Request"):
        return render_template("partials/scan_result.html", scan=scan, error=None)

    return jsonify(_serialize_scan(scan)), 201


@scans_bp.route("/requirements", methods=["POST"])
@login_required
@role_required("analyst")
def scan_requirements():
    """Execute a vulnerability scan from requirements.txt content.

    Expects JSON: {"requirements": "flask==2.2.5\\nrequests==2.31.0"}
    """
    data = request.get_json(silent=True)
    if not data or not data.get("requirements"):
        if request.headers.get("HX-Request"):
            return render_template("partials/scan_result.html", error="Requirements content is required."), 400
        return jsonify({"error": "Requirements content is required."}), 400

    # Input validation (OWASP A06)
    requirements_content, validation_err = validate_requirements_content(data["requirements"])
    if validation_err:
        if request.headers.get("HX-Request"):
            return render_template("partials/scan_result.html", error=validation_err), 400
        return jsonify({"error": validation_err}), 400

    audit_log("scan_requirements", f"lines={len(requirements_content.splitlines())}")

    scan = Scan(
        user_id=current_user.id,
        scan_type="requirements",
        packages_input=requirements_content,
        source="web",
        status="pending",
    )
    db.session.add(scan)
    db.session.commit()

    try:
        execute_requirements_scan(scan, requirements_content)
    except Exception as e:
        if request.headers.get("HX-Request"):
            return render_template("partials/scan_result.html", error=f"Scan failed: {str(e)}"), 500
        return jsonify({
            "error": f"Scan failed: {str(e)}",
            "scan_id": scan.id,
        }), 500

    if request.headers.get("HX-Request"):
        return render_template("partials/scan_result.html", scan=scan, error=None)

    return jsonify(_serialize_scan(scan)), 201


# ---------------------------------------------------------------------------
# Lambda Layer Upload
# ---------------------------------------------------------------------------


@scans_bp.route("/lambda-layer", methods=["POST"])
@login_required
@role_required("analyst")
def scan_lambda_layer():
    """Upload and scan a Lambda Layer ZIP file.

    Accepts multipart form with 'file' field containing the ZIP.
    """
    from web.scans.lambda_layer import extract_requirements_from_layer

    uploaded = request.files.get("file")

    # Input validation (OWASP A06)
    is_valid, file_err = validate_upload_file(uploaded)
    if not is_valid:
        if request.headers.get("HX-Request"):
            return render_template("partials/scan_result.html", error=file_err), 400
        return jsonify({"error": file_err}), 400

    audit_log("scan_lambda_layer", f"filename={uploaded.filename}")

    # Save to temp file
    tmp = tempfile.NamedTemporaryFile(suffix=".zip", delete=False)
    try:
        uploaded.save(tmp.name)
        tmp.close()

        requirements_content = extract_requirements_from_layer(tmp.name)
        if not requirements_content.strip():
            if request.headers.get("HX-Request"):
                return render_template("partials/scan_result.html", error="No Python packages found in the Lambda Layer ZIP."), 400
            return jsonify({"error": "No Python packages found in the Lambda Layer ZIP."}), 400

        scan = Scan(
            user_id=current_user.id,
            scan_type="lambda_layer",
            packages_input=requirements_content,
            source="web",
            status="pending",
        )
        db.session.add(scan)
        db.session.commit()

        try:
            execute_requirements_scan(scan, requirements_content)
        except Exception as e:
            if request.headers.get("HX-Request"):
                return render_template("partials/scan_result.html", error=f"Scan failed: {str(e)}"), 500
            return jsonify({"error": f"Scan failed: {str(e)}", "scan_id": scan.id}), 500

        if request.headers.get("HX-Request"):
            return render_template("partials/scan_result.html", scan=scan, error=None)

        return jsonify(_serialize_scan(scan)), 201

    finally:
        os.unlink(tmp.name)


# ---------------------------------------------------------------------------
# Dependency Tree
# ---------------------------------------------------------------------------


@scans_bp.route("/dependencies/<package_name>", methods=["GET"])
@login_required
@role_required("viewer")
def get_dependencies(package_name: str):
    """Get the dependency list for a package.

    Query params:
        version: optional package version
    """
    from core.scanner import extract_dependency_list

    version = request.args.get("version", "").strip()
    if version:
        lib_spec = f"{package_name}=={version}"
    else:
        lib_spec = f"{package_name}==0.0.0"  # will resolve to latest

    try:
        deps = extract_dependency_list(lib_spec)
    except Exception:
        deps = []

    if request.headers.get("HX-Request"):
        return render_template("partials/dependency_tree.html", package_name=package_name, version=version, dependencies=deps)

    return jsonify({"package": package_name, "version": version, "dependencies": deps}), 200


# ---------------------------------------------------------------------------
# Scan History
# ---------------------------------------------------------------------------


@scans_bp.route("/", methods=["GET"])
@login_required
@role_required("viewer")
def scan_history():
    """Return paginated scan history (25 per page), sorted by date descending."""
    page = request.args.get("page", 1, type=int)
    per_page = 25

    pagination = (
        Scan.query
        .order_by(desc(Scan.created_at))
        .paginate(page=page, per_page=per_page, error_out=False)
    )

    # Support JSON for API consumers
    if request.accept_mimetypes.best == "application/json":
        scans = [_serialize_scan_summary(s) for s in pagination.items]
        return jsonify({
            "scans": scans,
            "page": pagination.page,
            "pages": pagination.pages,
            "total": pagination.total,
            "has_next": pagination.has_next,
            "has_prev": pagination.has_prev,
        }), 200

    return render_template(
        "scans/history.html",
        scans=pagination.items,
        pagination=pagination,
    )


# ---------------------------------------------------------------------------
# Scan Detail
# ---------------------------------------------------------------------------


@scans_bp.route("/<int:scan_id>", methods=["GET"])
@login_required
@role_required("viewer")
def scan_detail(scan_id: int):
    """Return full scan detail with vulnerabilities grouped by package."""
    scan = Scan.query.get_or_404(scan_id)
    results = ScanResult.query.filter_by(scan_id=scan.id).all()

    # Group results by package
    packages: dict = {}
    for r in results:
        key = r.package_name
        if key not in packages:
            packages[key] = {
                "package_name": r.package_name,
                "package_version": r.package_version,
                "vulnerabilities": [],
            }
        packages[key]["vulnerabilities"].append(r)

    # Support JSON for API consumers
    if request.accept_mimetypes.best == "application/json":
        json_packages = {}
        for key, pkg in packages.items():
            json_packages[key] = {
                "package_name": pkg["package_name"],
                "package_version": pkg["package_version"],
                "vulnerabilities": [_serialize_result(v) for v in pkg["vulnerabilities"]],
            }
        return jsonify({
            "scan": _serialize_scan(scan),
            "packages": list(json_packages.values()),
        }), 200

    return render_template(
        "scans/detail.html",
        scan=scan,
        packages=list(packages.values()),
    )


# ---------------------------------------------------------------------------
# Scan Comparison
# ---------------------------------------------------------------------------


@scans_bp.route("/<int:scan_id>/compare", methods=["GET"])
@login_required
@role_required("viewer")
def scan_compare(scan_id: int):
    """Compare a scan with the previous scan (diff vulnerabilities).

    Returns new, resolved, and unchanged vulnerability IDs.
    """
    current_scan = Scan.query.get_or_404(scan_id)

    # Find the previous completed scan
    previous_scan = (
        Scan.query
        .filter(Scan.id < scan_id, Scan.status == "completed")
        .order_by(desc(Scan.created_at))
        .first()
    )

    current_vuln_ids = set(
        r.vuln_id for r in ScanResult.query.filter_by(scan_id=current_scan.id).all()
        if r.vuln_id
    )

    if previous_scan is None:
        return jsonify({
            "current_scan_id": current_scan.id,
            "previous_scan_id": None,
            "new_vulnerabilities": sorted(current_vuln_ids),
            "resolved_vulnerabilities": [],
            "unchanged_vulnerabilities": [],
        }), 200

    previous_vuln_ids = set(
        r.vuln_id for r in ScanResult.query.filter_by(scan_id=previous_scan.id).all()
        if r.vuln_id
    )

    new_vulns = current_vuln_ids - previous_vuln_ids
    resolved_vulns = previous_vuln_ids - current_vuln_ids
    unchanged_vulns = current_vuln_ids & previous_vuln_ids

    return jsonify({
        "current_scan_id": current_scan.id,
        "previous_scan_id": previous_scan.id,
        "new_vulnerabilities": sorted(new_vulns),
        "resolved_vulnerabilities": sorted(resolved_vulns),
        "unchanged_vulnerabilities": sorted(unchanged_vulns),
    }), 200


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------


def _serialize_scan(scan: Scan) -> dict:
    """Full scan serialization."""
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
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    }


def _serialize_scan_summary(scan: Scan) -> dict:
    """Lightweight scan serialization for history lists."""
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


def _serialize_result(result: ScanResult) -> dict:
    """Serialize a single scan result."""
    return {
        "id": result.id,
        "vuln_id": result.vuln_id,
        "source": result.source,
        "severity": result.severity,
        "cvss_score": float(result.cvss_score) if result.cvss_score else None,
        "summary": result.summary,
        "package_name": result.package_name,
        "package_version": result.package_version,
    }

"""Scan routes — execution, history, and detail views."""

import os
import tempfile

from flask import request, jsonify, abort, render_template, current_app
from flask_login import login_required, current_user
from sqlalchemy import desc, func

from web.scans import scans_bp
from web.extensions import db
from web.models.scan import Scan, ScanResult
from web.auth.decorators import role_required
from web.scans.tasks import execute_single_scan, execute_requirements_scan
from web.scans.jobs import QueueUnavailable, enqueue_scan, request_cancel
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


def _bad_scan_input(message: str):
    if request.headers.get("HX-Request"):
        return render_template("partials/scan_result.html", error=message), 400
    return jsonify({"error": message}), 400


def _enqueue_web_scan(scan):
    try:
        enqueue_scan(scan)
    except QueueUnavailable as exc:
        db.session.rollback()
        return render_template("partials/scan_result.html", error=str(exc)), 503
    return render_template("partials/scan_result.html", scan=scan, error=None)


@scans_bp.route("/single", methods=["POST"])
@login_required
@role_required("analyst")
def scan_single():
    """Execute a single-package vulnerability scan.

    Expects a package and exact version, either separately or as name==version.
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data.get("package"):
        return _bad_scan_input("Package name is required.")

    raw_package = data["package"]
    raw_version = data.get("version") or ""
    if not isinstance(raw_package, str) or not isinstance(raw_version, str):
        return _bad_scan_input("Package name and version must be text.")
    raw_package = raw_package.strip()
    raw_version = raw_version.strip()
    if "==" in raw_package:
        parts = raw_package.split("==")
        if len(parts) != 2 or not parts[1].strip():
            return _bad_scan_input("Use the format name==version.")
        raw_package, inline_version = (part.strip() for part in parts)
        if raw_version and raw_version != inline_version:
            return _bad_scan_input("The two specified versions do not match.")
        raw_version = inline_version

    package_name = validate_package_name(raw_package)
    if not package_name:
        return _bad_scan_input("Invalid package name. Use only letters, numbers, dots, hyphens, underscores.")
    if not raw_version:
        return _bad_scan_input("An exact package version is required.")
    package_version = validate_version(raw_version)
    if not package_version:
        return _bad_scan_input("Invalid version format.")

    # Build packages_input string for record
    packages_input = f"{package_name}=={package_version}"

    audit_log("scan_single", f"package={packages_input}")

    scan = Scan(
        user_id=current_user.id,
        scan_type="single",
        packages_input=packages_input,
        source="web",
        status="pending",
    )
    if request.headers.get("HX-Request") and current_app.config["SCAN_ASYNC_WEB_ENABLED"]:
        return _enqueue_web_scan(scan)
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
    if not isinstance(data, dict) or not data.get("requirements"):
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
    if request.headers.get("HX-Request") and current_app.config["SCAN_ASYNC_WEB_ENABLED"]:
        return _enqueue_web_scan(scan)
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

        try:
            requirements_content = extract_requirements_from_layer(tmp.name)
        except ValueError as exc:
            return _bad_scan_input(str(exc))
        if not requirements_content.strip():
            if request.headers.get("HX-Request"):
                return render_template("partials/scan_result.html", error="No Python packages found in the Lambda Layer ZIP."), 400
            return jsonify({"error": "No Python packages found in the Lambda Layer ZIP."}), 400

        requirements_content, validation_err = validate_requirements_content(requirements_content)
        if validation_err:
            return _bad_scan_input(validation_err)

        scan = Scan(
            user_id=current_user.id,
            scan_type="lambda_layer",
            packages_input=requirements_content,
            source="web",
            status="pending",
        )
        if request.headers.get("HX-Request") and current_app.config["SCAN_ASYNC_WEB_ENABLED"]:
            return _enqueue_web_scan(scan)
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


@scans_bp.route("/<int:scan_id>/status", methods=["GET"])
@login_required
def scan_status(scan_id):
    scan = Scan.visible_to(current_user).filter_by(id=scan_id).first_or_404()
    return render_template("partials/scan_result.html", scan=scan, error=None)


@scans_bp.route("/<int:scan_id>/cancel", methods=["POST"])
@login_required
@role_required("analyst")
def cancel_scan(scan_id):
    scan = Scan.visible_to(current_user).filter_by(id=scan_id).first_or_404()
    if not request_cancel(scan):
        db.session.rollback()
        return render_template("partials/scan_result.html", error="Scan is not an active asynchronous job."), 409
    return render_template("partials/scan_result.html", scan=scan, error=None)


@scans_bp.route("/dependencies/<package_name>", methods=["GET"])
@login_required
@role_required("viewer")
def get_dependencies(package_name: str):
    """Get the dependency list for a package.

    Query params:
        version: exact package version
    """
    from dataclasses import asdict
    from core.dependencies import declared_dependency_names, resolve_dependencies

    version = request.args.get("version", "").strip()
    try:
        if not version:
            raise ValueError("An exact package version is required.")
        result = resolve_dependencies(f"{package_name}=={version}", include_transitive=False)
        deps = declared_dependency_names(result)
    except (ValueError, RuntimeError) as exc:
        status = 400 if isinstance(exc, ValueError) else 502
        if request.headers.get("HX-Request"):
            return render_template("partials/dependency_tree.html", error=str(exc)), status
        return jsonify({"error": str(exc)}), status

    if request.headers.get("HX-Request"):
        return render_template("partials/dependency_tree.html", package_name=package_name, version=version,
                               dependencies=deps, resolution=result)

    return jsonify({"package": package_name, "version": version, "dependencies": deps,
                    "resolution": {"requested_name": result.requested_name,
                                   "requested_version": result.requested_version,
                                   "artifact": asdict(result.root)}}), 200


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
        Scan.visible_to(current_user)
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
    from packaging.utils import canonicalize_name

    scan = Scan.visible_to(current_user).filter_by(id=scan_id).first_or_404()
    results = ScanResult.query.filter_by(scan_id=scan.id).all()

    # Group results by package
    packages: dict = {}
    for entry in scan.coverage or []:
        if not isinstance(entry, dict):
            continue
        name, version = entry.get("package_name"), entry.get("package_version")
        if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
            continue
        key = (canonicalize_name(name), version)
        packages.setdefault(key, {
            "package_name": name,
            "package_version": version,
            "vulnerabilities": [],
        })
    for r in results:
        key = (canonicalize_name(r.package_name), r.package_version)
        if key not in packages:
            packages[key] = {
                "package_name": r.package_name,
                "package_version": r.package_version,
                "vulnerabilities": [],
            }
        packages[key]["vulnerabilities"].append(r)

    # Support JSON for API consumers
    if request.accept_mimetypes.best == "application/json":
        json_packages = []
        for pkg in packages.values():
            json_packages.append({
                "package_name": pkg["package_name"],
                "package_version": pkg["package_version"],
                "vulnerabilities": [_serialize_result(v) for v in pkg["vulnerabilities"]],
            })
        return jsonify({
            "scan": _serialize_scan(scan),
            "packages": json_packages,
        }), 200

    return render_template(
        "scans/detail.html",
        scan=scan,
        packages=list(packages.values()),
    )


# ---------------------------------------------------------------------------
# Scan Comparison
# ---------------------------------------------------------------------------


@scans_bp.route("/versions", methods=["GET", "POST"])
@login_required
@role_required("analyst")
def compare_package_versions():
    """Compare explicit package versions or scan recent PyPI candidates."""
    import requests
    from core.version_comparison import compare_versions, latest_pypi_versions

    values = {
        "package": request.values.get("package", "").strip(),
        "current_version": request.values.get("current_version", "").strip(),
        "target_version": request.values.get("target_version", "").strip(),
    }
    comparison = None
    error = None
    action = request.form.get("action")
    if request.method == "POST":
        try:
            if action == "recommend":
                targets = latest_pypi_versions(values["package"], values["current_version"])
                if not targets:
                    raise ValueError("No newer stable PyPI versions with recognized distributions were found.")
            elif action == "compare":
                targets = [values["target_version"]]
            else:
                raise ValueError("Select a comparison action.")
            comparison = compare_versions(values["package"], values["current_version"], targets)
        except (ValueError, requests.RequestException) as exc:
            error = str(exc)
    return render_template(
        "scans/versions.html", values=values, comparison=comparison, error=error, action=action,
    ), 400 if error else 200


@scans_bp.route("/<int:scan_id>/compare", methods=["GET"])
@login_required
@role_required("viewer")
def scan_compare(scan_id: int):
    """Disable historical comparison until scans have project identities."""
    Scan.visible_to(current_user).filter_by(id=scan_id).first_or_404()
    return jsonify({"error": "Historical scan comparison is unavailable until project identities are supported."}), 409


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
        "status": scan.effective_status,
        "coverage": scan.coverage,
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
        "status": scan.effective_status,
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
        "cvss_score": float(result.cvss_score) if result.cvss_score is not None else None,
        "summary": result.summary,
        "package_name": result.package_name,
        "package_version": result.package_version,
    }

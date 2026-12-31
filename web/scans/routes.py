"""Scan routes — execution, history, and detail views."""

import os
import tempfile

from flask import request, jsonify, abort, render_template, current_app
from flask_login import login_required, current_user
from sqlalchemy import desc, func
from sqlalchemy.orm import selectinload

from web.scans import scans_bp
from web.extensions import db
from web.models.scan import Scan, ScanResult
from web.auth.decorators import ROLE_HIERARCHY, role_required
from web.projects.access import project_membership, scan_write_access
from web.scans.tasks import execute_single_scan, execute_requirements_scan, execute_composer_scan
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


def _scan_project(project_id):
    from uuid import UUID

    if not isinstance(project_id, str):
        raise ValueError("Select a project.")
    try:
        project_id = str(UUID(project_id))
    except ValueError as exc:
        raise ValueError("Select a valid project.") from exc
    project_membership(current_user.id, project_id, "analyst")
    return project_id


def _can_manage_scan(scan):
    from web.models.project import ProjectMembership

    if ROLE_HIERARCHY.get(current_user.role, 0) < ROLE_HIERARCHY["analyst"]:
        return False
    if scan.project_id is None:
        return scan.user_id == current_user.id
    return ProjectMembership.query.filter_by(
        project_id=scan.project_id, user_id=current_user.id
    ).filter(ProjectMembership.role.in_(("owner", "analyst"))).first() is not None


def _scan_result(scan):
    return render_template("partials/scan_result.html", scan=scan, error=None,
                           can_cancel=_can_manage_scan(scan))


def _list_page(items, parameter, per_page=20):
    page = request.args.get(parameter, 1, type=int)
    pages = max(1, (len(items) + per_page - 1) // per_page)
    if page is None or page < 1 or page > pages:
        abort(404)
    return items[(page - 1) * per_page:page * per_page], page, pages


def _enqueue_web_scan(scan):
    try:
        enqueue_scan(scan)
    except QueueUnavailable as exc:
        db.session.rollback()
        return render_template("partials/scan_result.html", error=str(exc)), 503
    return _scan_result(scan)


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
    try:
        project_id = _scan_project(data.get("project_id"))
    except ValueError as exc:
        return _bad_scan_input(str(exc))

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
        project_id=project_id,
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
    except Exception:
        current_app.logger.exception("Scan %s failed", scan.id)
        audit_log("scan_single", f"scan_id={scan.id} execution failed", success=False)
        if request.headers.get("HX-Request"):
            return render_template("partials/scan_result.html", error="Scan execution failed."), 500
        return jsonify({
            "error": "Scan execution failed.",
            "scan_id": scan.id,
        }), 500

    if request.headers.get("HX-Request"):
        return _scan_result(scan)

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
    try:
        project_id = _scan_project(data.get("project_id"))
    except ValueError as exc:
        return _bad_scan_input(str(exc))

    # Input validation (OWASP A06)
    requirements_content, validation_err = validate_requirements_content(data["requirements"])
    if validation_err:
        if request.headers.get("HX-Request"):
            return render_template("partials/scan_result.html", error=validation_err), 400
        return jsonify({"error": validation_err}), 400

    audit_log("scan_requirements", f"lines={len(requirements_content.splitlines())}")

    scan = Scan(
        user_id=current_user.id,
        project_id=project_id,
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
    except Exception:
        current_app.logger.exception("Scan %s failed", scan.id)
        if request.headers.get("HX-Request"):
            return render_template("partials/scan_result.html", error="Scan execution failed."), 500
        return jsonify({
            "error": "Scan execution failed.",
            "scan_id": scan.id,
        }), 500

    if request.headers.get("HX-Request"):
        return _scan_result(scan)

    return jsonify(_serialize_scan(scan)), 201


# ---------------------------------------------------------------------------
# Lambda Layer Upload
# ---------------------------------------------------------------------------


@scans_bp.route("/composer", methods=["POST"])
@login_required
@role_required("analyst")
def scan_composer():
    from core.composer import MAX_COMPOSER_BYTES, composer_dependencies, composer_lock_snapshot, parse_composer_lock

    try:
        project_id = _scan_project(request.form.get("project_id"))
    except ValueError as exc:
        return _bad_scan_input(str(exc))
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return _bad_scan_input("A composer.lock file is required.")
    try:
        raw = uploaded.stream.read(MAX_COMPOSER_BYTES + 1)
        packages = parse_composer_lock(raw)
        dependencies = composer_dependencies(raw)
    except ValueError as exc:
        return _bad_scan_input(str(exc))
    snapshot = composer_lock_snapshot(packages, dependencies)
    audit_log("scan_composer", f"packages={len(packages)}")
    scan = Scan(user_id=current_user.id, project_id=project_id, scan_type="composer",
                packages_input=snapshot, source="web", status="pending")
    if request.headers.get("HX-Request") and current_app.config["SCAN_ASYNC_WEB_ENABLED"]:
        return _enqueue_web_scan(scan)
    db.session.add(scan)
    db.session.commit()
    try:
        execute_composer_scan(scan, snapshot)
    except Exception:
        current_app.logger.exception("Scan %s failed", scan.id)
        if request.headers.get("HX-Request"):
            return render_template("partials/scan_result.html", error="Scan execution failed."), 500
        return jsonify({"error": "Scan execution failed.", "scan_id": scan.id}), 500
    if request.headers.get("HX-Request"):
        return _scan_result(scan)
    return jsonify(_serialize_scan(scan)), 201


@scans_bp.route("/lambda-layer", methods=["POST"])
@login_required
@role_required("analyst")
def scan_lambda_layer():
    """Upload and scan a Lambda Layer ZIP file.

    Accepts multipart form with 'file' field containing the ZIP.
    """
    from web.scans.lambda_layer import extract_requirements_from_layer
    try:
        project_id = _scan_project(request.form.get("project_id"))
    except ValueError as exc:
        return _bad_scan_input(str(exc))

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
            project_id=project_id,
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
        except Exception:
            current_app.logger.exception("Scan %s failed", scan.id)
            if request.headers.get("HX-Request"):
                return render_template("partials/scan_result.html", error="Scan execution failed."), 500
            return jsonify({"error": "Scan execution failed.", "scan_id": scan.id}), 500

        if request.headers.get("HX-Request"):
            return _scan_result(scan)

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
    return _scan_result(scan)


@scans_bp.route("/<int:scan_id>/cancel", methods=["POST"])
@login_required
@role_required("analyst")
def cancel_scan(scan_id):
    scan = Scan.visible_to(current_user).filter_by(id=scan_id).first_or_404()
    scan_write_access(current_user.id, scan)
    if not request_cancel(scan):
        db.session.rollback()
        return render_template("partials/scan_result.html", error="Scan is not an active asynchronous job."), 409
    audit_log("scan_cancel_requested", f"scan_id={scan.id}")
    return _scan_result(scan)


@scans_bp.route("/dependencies/<package_name>", methods=["POST"])
@login_required
@role_required("analyst")
def get_dependencies(package_name: str):
    """Get the dependency list for a package.

    Query params:
        version: exact package version
    """
    from core.dependencies import declared_dependency_names, fetch_pypi_declared_dependencies

    scan_id = request.args.get("scan_id", type=int)
    if scan_id is None:
        return jsonify({"error": "A scan ID is required."}), 400
    scan = Scan.visible_to(current_user).filter_by(id=scan_id).first_or_404()
    scan_write_access(current_user.id, scan)
    version = request.args.get("version", "").strip()
    try:
        if not version:
            raise ValueError("An exact package version is required.")
        result = fetch_pypi_declared_dependencies(f"{package_name}=={version}")
        deps = declared_dependency_names(result)
    except (ValueError, RuntimeError) as exc:
        status = 400 if isinstance(exc, ValueError) else 502
        if request.headers.get("HX-Request"):
            return render_template("partials/dependency_tree.html", error=str(exc)), status
        return jsonify({"error": str(exc)}), status

    if request.headers.get("HX-Request"):
        return render_template("partials/dependency_tree.html", package_name=package_name, version=version,
                               dependencies=result.requirements, resolution=result)

    return jsonify({"package": package_name, "version": version, "dependencies": deps,
                    "requirements": list(result.requirements),
                    "resolution": {"requested_name": result.requested_name,
                                   "requested_version": result.requested_version,
                                   "artifact": None,
                                   "metadata": {"name": result.name, "version": result.version,
                                                "source": result.source,
                                                "requirements_available": result.requirements_available}}}), 200


# ---------------------------------------------------------------------------
# Scan History
# ---------------------------------------------------------------------------


@scans_bp.route("/", methods=["GET"])
@login_required
@role_required("viewer")
def scan_history():
    """Return paginated scan history (25 per page), sorted by date descending."""
    from uuid import UUID
    from web.models.project import ProjectMembership

    page = request.args.get("page", 1, type=int)
    filter_project = request.args.get("filter_project", "").strip()
    filter_status = request.args.get("filter_status", "").strip()
    query = Scan.visible_to(current_user).options(selectinload(Scan.project))
    if filter_project == "legacy":
        query = query.filter(Scan.project_id.is_(None))
    elif filter_project:
        try:
            filter_project = str(UUID(filter_project))
        except ValueError:
            abort(400)
        project_membership(current_user.id, filter_project)
        query = query.filter_by(project_id=filter_project)
    if filter_status:
        if filter_status not in ("pending", "running", "completed", "partial", "failed", "cancelled"):
            abort(400)
        query = query.filter_by(status=filter_status)

    pagination = query.order_by(desc(Scan.created_at), desc(Scan.id)).paginate(
        page=page, per_page=25, error_out=False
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

    memberships = (ProjectMembership.query.filter_by(user_id=current_user.id)
                   .options(selectinload(ProjectMembership.project)).all())
    scan_projects = [member for member in memberships if member.role in ("owner", "analyst")] \
        if ROLE_HIERARCHY.get(current_user.role, 0) >= ROLE_HIERARCHY["analyst"] else []
    selected_project = request.args.get("project_id")
    if selected_project:
        if current_user.role not in ("workspace_owner", "admin", "analyst"):
            abort(403)
        try:
            selected_project = _scan_project(selected_project)
        except ValueError:
            abort(400)
    return render_template(
        "scans/history.html",
        scans=pagination.items,
        pagination=pagination,
        scan_projects=scan_projects,
        memberships=memberships,
        selected_project=selected_project,
        filter_project=filter_project,
        filter_status=filter_status,
    )


# ---------------------------------------------------------------------------
# Scan Detail
# ---------------------------------------------------------------------------


@scans_bp.route("/<int:scan_id>", methods=["GET"])
@login_required
@role_required("viewer")
def scan_detail(scan_id: int):
    """Return full scan detail with vulnerabilities grouped by package."""
    from decimal import Decimal, InvalidOperation
    from packaging.utils import canonicalize_name

    def package_key(name, version):
        return (name if "/" in name else canonicalize_name(name), version)

    scan = Scan.visible_to(current_user).filter_by(id=scan_id).first_or_404()
    query = ScanResult.query.filter_by(scan_id=scan.id)
    severity = request.args.get("severity", "").strip().lower()
    cvss_min = request.args.get("cvss_min", "").strip()
    cvss_max = request.args.get("cvss_max", "").strip()
    if severity not in ("", "critical", "high", "medium", "low", "unknown"):
        abort(400)
    bounds = []
    for value in (cvss_min, cvss_max):
        if not value:
            bounds.append(None)
            continue
        try:
            number = Decimal(value)
            if not number.is_finite() or not 0 <= number <= 10:
                raise ValueError
        except (InvalidOperation, ValueError):
            abort(400)
        bounds.append(number)
    if bounds[0] is not None and bounds[1] is not None and bounds[0] > bounds[1]:
        abort(400)
    if severity:
        query = query.filter(func.coalesce(func.lower(ScanResult.severity), "unknown") == severity)
    if bounds[0] is not None:
        query = query.filter(ScanResult.cvss_score >= bounds[0])
    if bounds[1] is not None:
        query = query.filter(ScanResult.cvss_score <= bounds[1])
    filtered = bool(severity or cvss_min or cvss_max)
    wants_json = request.accept_mimetypes.best == "application/json"
    pagination = None
    counts = {}
    if wants_json:
        results = query.order_by(ScanResult.id).all()
    else:
        pagination = query.order_by(func.lower(ScanResult.package_name), ScanResult.package_version,
                                    ScanResult.id).paginate(
            page=request.args.get("page", 1, type=int), per_page=20,
        )
        results = pagination.items
        grouped = (query.with_entities(ScanResult.package_name, ScanResult.package_version, func.count(ScanResult.id))
                   .group_by(ScanResult.package_name, ScanResult.package_version).all())
        for name, version, count in grouped:
            key = package_key(name, version)
            counts[key] = counts.get(key, 0) + count

    # Group results by package
    packages: dict = {}
    metadata = {}
    for entry in scan.coverage or []:
        if not isinstance(entry, dict):
            continue
        name, version = entry.get("package_name"), entry.get("package_version")
        if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
            continue
        key = package_key(name, version)
        metadata[key] = {"ecosystem": entry.get("ecosystem", "pypi"), "scope": entry.get("scope")}
        if not filtered and (wants_json or key not in counts):
            packages.setdefault(key, {
                "package_name": name,
                "package_version": version,
                **metadata[key],
                "vulnerabilities": [],
                "total": 0,
            })
    for r in results:
        key = package_key(r.package_name, r.package_version)
        if key not in packages:
            packages[key] = {
                "package_name": r.package_name,
                "package_version": r.package_version,
                **metadata.get(key, {"ecosystem": "pypi", "scope": None}),
                "vulnerabilities": [],
                "total": counts.get(key, 0),
            }
        packages[key]["vulnerabilities"].append(r)

    # Support JSON for API consumers
    if wants_json:
        json_packages = []
        for pkg in packages.values():
            json_packages.append({
                "package_name": pkg["package_name"],
                "package_version": pkg["package_version"],
                "ecosystem": pkg["ecosystem"],
                "scope": pkg["scope"],
                "vulnerabilities": [_serialize_result(v) for v in pkg["vulnerabilities"]],
            })
        return jsonify({
            "scan": _serialize_scan(scan),
            "packages": json_packages,
        }), 200

    empty_packages = [pkg for pkg in packages.values() if not pkg["vulnerabilities"]]
    empty_total = len(empty_packages)
    empty_packages, empty_page, empty_pages = _list_page(empty_packages, "empty_page")
    coverage, coverage_page, coverage_pages = _list_page(scan.coverage or [], "coverage_page")
    from web.scans.historical import finding_reminders
    reminders = finding_reminders(scan, results)
    return render_template(
        "scans/detail.html",
        scan=scan,
        packages=[pkg for pkg in packages.values() if pkg["vulnerabilities"]],
        empty_packages=empty_packages,
        empty_total=empty_total,
        empty_page=empty_page,
        empty_pages=empty_pages,
        coverage=coverage,
        coverage_page=coverage_page,
        coverage_pages=coverage_pages,
        reminders=reminders,
        can_resolve=_can_manage_scan(scan),
        pagination=pagination,
        filter_severity=severity,
        filter_cvss_min=cvss_min,
        filter_cvss_max=cvss_max,
        filtered=filtered,
    )


@scans_bp.route("/<int:scan_id>/dependency-tree")
@login_required
@role_required("viewer")
def inventory_dependency_tree(scan_id):
    from packaging.utils import canonicalize_name
    from web.scans.dependency_graph import build_tree, inventory_graph

    scan = Scan.visible_to(current_user).filter_by(id=scan_id).first_or_404()
    try:
        nodes, origin = inventory_graph(scan)
        if "component" in request.args:
            index = request.args.get("component", type=int)
            if index is None:
                abort(400)
        else:
            name, version, ecosystem = (request.args.get("package"), request.args.get("version"),
                                        request.args.get("ecosystem"))
            if not name or not version or ecosystem not in ("pypi", "composer"):
                abort(400)
            normalized = name if ecosystem == "composer" else canonicalize_name(name)
            matches = [index for index, node in enumerate(nodes)
                       if node["ecosystem"] == ecosystem and node["version"] == version
                       and (node["name"] if ecosystem == "composer" else canonicalize_name(node["name"])) == normalized]
            if len(matches) != 1:
                raise ValueError("The package is absent or ambiguous in this inventory.")
            index = matches[0]
        tree = build_tree(scan, nodes, index)
        error = None
    except ValueError as exc:
        tree, origin, error = None, None, str(exc)
    return render_template("scans/dependency_graph.html", scan=scan, tree=tree, origin=origin, error=error)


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
    """Compare with the nearest prior scan of the same project and package scope."""
    from sqlalchemy import and_, or_
    from web.scans.historical import compare_scans, scan_scope

    scan = Scan.visible_to(current_user).filter_by(id=scan_id).first_or_404()
    scope = scan_scope(scan)
    comparison = None
    previous = None
    error = None
    if not scan.project_id or not scan.created_at or scope is None:
        error = "This scan has no verified project and package scope available for comparison."
    else:
        candidates = (Scan.visible_to(current_user).filter(
            Scan.project_id == scan.project_id,
            or_(Scan.created_at < scan.created_at,
                and_(Scan.created_at == scan.created_at, Scan.id < scan.id)),
        ).order_by(Scan.created_at.desc(), Scan.id.desc()).yield_per(50))
        for candidate in candidates:
            candidate_scope = scan_scope(candidate)
            if candidate_scope is None:
                continue
            comparison = compare_scans(candidate, scan, candidate_scope, scope)
            if comparison is not None:
                previous = candidate
                break
        if previous is None:
            error = "No earlier scan with the same package and source scope was found in this project."

    if request.accept_mimetypes.best == "application/json":
        if error:
            return jsonify({"error": error}), 409
        return jsonify({"previous_scan_id": previous.id, "current_scan_id": scan.id, **comparison})
    rows, page, pages = _list_page(comparison["rows"] if comparison else [], "page")
    return render_template("scans/compare.html", scan=scan, previous=previous, comparison=comparison,
                           error=error, rows=rows, page=page, pages=pages), 409 if error else 200


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------


def _serialize_scan(scan: Scan) -> dict:
    """Full scan serialization."""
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
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    }


def _serialize_scan_summary(scan: Scan) -> dict:
    """Lightweight scan serialization for history lists."""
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

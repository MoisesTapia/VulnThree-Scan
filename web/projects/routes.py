"""Project administration and project-scoped API tokens."""

import secrets
from datetime import datetime, timedelta

from flask import abort, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload

from web.auth.decorators import _compute_token_fingerprint
from web.auth.routes import validate_password
from web.extensions import bcrypt, db, limiter
from web.models.project import Project, ProjectMembership
from web.models.scan import Scan
from web.models.report import Report
from web.models.sbom import SBOMInventory
from web.models.user import APIToken, User
from web.projects import projects_bp
from web.projects.access import PROJECT_ROLES, project_membership
from web.security import audit_log


def _require_project_owner(project_id):
    project_membership(current_user.id, project_id, "owner")
    user = User.query.filter_by(id=current_user.id).populate_existing().with_for_update().one()
    if (not user.is_active or user.role not in ("workspace_owner", "admin")
            or user.security_version != session.get("_security_version")):
        abort(403)


@projects_bp.route("/")
@login_required
def index():
    search = request.args.get("q", "").strip()
    if len(search) > 100:
        abort(400)
    query = (ProjectMembership.query.join(Project)
             .options(selectinload(ProjectMembership.project))
             .filter(ProjectMembership.user_id == current_user.id))
    if search:
        query = query.filter(Project.name.icontains(search, autoescape=True))
    pagination = (query.order_by(Project.name, Project.id)
                  .paginate(page=request.args.get("page", 1, type=int), per_page=12, error_out=False))
    if pagination.pages and pagination.page > pagination.pages:
        pagination = query.order_by(Project.name, Project.id).paginate(
            page=pagination.pages, per_page=12, error_out=False
        )
    return render_template("projects/index.html", memberships=pagination.items,
                           pagination=pagination, search=search)


@projects_bp.route("/", methods=["POST"])
@login_required
@limiter.limit("20/hour")
def create():
    if current_user.role not in ("workspace_owner", "admin"):
        abort(403)
    name = request.form.get("name", "").strip()
    if not name or len(name) > 100:
        flash("Project name must be between 1 and 100 characters.", "error")
        return redirect(url_for("projects.index"))
    user = User.query.filter_by(id=current_user.id).populate_existing().with_for_update().one()
    if (not user.is_active or user.role not in ("workspace_owner", "admin")
            or user.security_version != session.get("_security_version")):
        abort(403)
    project = Project(name=name, owner_id=user.id)
    db.session.add(project)
    db.session.flush()
    db.session.add(ProjectMembership(project_id=project.id, user_id=current_user.id, role="owner"))
    db.session.commit()
    audit_log("project_created", f"project_id={project.id}")
    return redirect(url_for("projects.detail", project_id=project.id))


@projects_bp.route("/<uuid:project_id>/delete", methods=["POST"])
@login_required
def delete_project(project_id):
    from web.models.aws_account import AWSResourceGrant
    from web.models.scan_job import ScanJob
    from web.models.tracked_finding import TrackedFinding, TrackingCheck

    project_id = str(project_id)
    _require_project_owner(project_id)
    project = Project.query.filter_by(id=project_id).with_for_update().first_or_404()
    if project.owner_id != current_user.id:
        abort(403)
    scans = Scan.query.filter_by(project_id=project_id)
    scan_ids = [scan.id for scan in scans.with_for_update().all()]
    if (Scan.query.filter(Scan.id.in_(scan_ids), Scan.status.in_(("pending", "running"))).first()
            or ScanJob.query.filter(ScanJob.scan_id.in_(scan_ids),
                                    ScanJob.status.in_(("pending", "running"))).first()):
        flash("Cancel or finish active scans before deleting this project.", "error")
        return redirect(url_for("projects.detail", project_id=project_id))
    if Report.query.filter(Report.scan_id.in_(scan_ids), Report.file_path.isnot(None)).first():
        flash("This project has legacy report files; contact an administrator before deletion.", "error")
        return redirect(url_for("projects.detail", project_id=project_id))
    try:
        watch_ids = db.session.query(TrackedFinding.id).filter_by(project_id=project_id)
        TrackingCheck.query.filter(TrackingCheck.tracked_finding_id.in_(watch_ids)).delete(synchronize_session=False)
        TrackedFinding.query.filter_by(project_id=project_id).delete(synchronize_session=False)
        for scan in scans.all():
            db.session.delete(scan)
        db.session.flush()
        SBOMInventory.query.filter_by(project_id=project_id).delete(synchronize_session=False)
        APIToken.query.filter_by(project_id=project_id).delete(synchronize_session=False)
        AWSResourceGrant.query.filter_by(project_id=project_id).delete(synchronize_session=False)
        ProjectMembership.query.filter_by(project_id=project_id).delete(synchronize_session=False)
        db.session.delete(project)
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        current_app.logger.exception("Could not delete project %s due to dependent data", project_id)
        flash("Project could not be deleted because other records depend on it.", "error")
        return redirect(url_for("projects.detail", project_id=project_id))
    audit_log("project_deleted", f"project_id={project_id}")
    flash("Project and its associated scans, SBOMs and keys were permanently deleted.", "success")
    return redirect(url_for("projects.index"))


@projects_bp.route("/<uuid:project_id>/transfer", methods=["POST"])
@login_required
def transfer_project(project_id):
    project_id = str(project_id)
    _require_project_owner(project_id)
    username = request.form.get("username", "").strip()
    target = User.query.filter_by(username=username).with_for_update().first()
    project = Project.query.filter_by(id=project_id).with_for_update().first_or_404()
    if project.owner_id != current_user.id:
        abort(403)
    member = ProjectMembership.query.filter_by(project_id=project_id, user_id=target.id).first() if target else None
    if (not target or not target.is_active or target.id == current_user.id
            or target.role not in ("workspace_owner", "admin") or member is None):
        flash("Choose an active project member with a workspace owner or administrator role.", "error")
        return redirect(url_for("projects.detail", project_id=project_id))
    current_member = ProjectMembership.query.filter_by(project_id=project_id, user_id=current_user.id).one()
    current_member.role = "analyst"
    member.role = "owner"
    project.owner_id = target.id
    db.session.commit()
    audit_log("project_transferred", f"project_id={project_id} user_id={target.id}", subject_id=target.id)
    flash("Project ownership transferred.", "success")
    return redirect(url_for("projects.detail", project_id=project_id))


@projects_bp.route("/<uuid:project_id>")
@login_required
def detail(project_id):
    project_id = str(project_id)
    membership = project_membership(current_user.id, project_id)
    tokens = APIToken.query.filter_by(user_id=current_user.id, project_id=project_id).all()
    scans = (Scan.visible_to(current_user).filter_by(project_id=project_id)
             .order_by(Scan.created_at.desc(), Scan.id.desc())
             .paginate(page=request.args.get("page", 1, type=int), per_page=10))
    inventories = (SBOMInventory.query.filter_by(project_id=project_id)
                   .order_by(SBOMInventory.created_at.desc(), SBOMInventory.id.desc())
                   .paginate(page=request.args.get("sbom_page", 1, type=int), per_page=10))
    return render_template("projects/detail.html", project=membership.project, membership=membership,
                           tokens=tokens, now=datetime.utcnow(), scans=scans, inventories=inventories)


@projects_bp.route("/<uuid:project_id>/context", methods=["POST"])
@login_required
def update_context(project_id):
    project_id = str(project_id)
    _require_project_owner(project_id)
    description = request.form.get("description", "").strip()
    criticality = request.form.get("criticality", "").strip()
    if len(description) > 2000 or criticality not in ("", "critical", "high", "medium", "low"):
        flash("Description must be at most 2000 characters and criticality must be valid.", "error")
        return redirect(url_for("projects.detail", project_id=project_id, _anchor="project-context"))
    project = Project.query.filter_by(id=project_id).with_for_update().first_or_404()
    project.description = description or None
    project.criticality = criticality or None
    db.session.commit()
    audit_log("project_context_updated", f"project_id={project_id}")
    flash("Project context updated.", "success")
    return redirect(url_for("projects.detail", project_id=project_id, _anchor="project-context"))


@projects_bp.route("/<uuid:project_id>/tracking")
@login_required
def tracking(project_id):
    from web.models.tracked_finding import TrackedFinding
    from web.scans.monitoring import watch_observation

    project_id = str(project_id)
    membership = project_membership(current_user.id, project_id)
    watches = (TrackedFinding.query.filter_by(project_id=project_id)
               .order_by(TrackedFinding.created_at.desc(), TrackedFinding.id.desc())
               .paginate(page=request.args.get("page", 1, type=int), per_page=20))
    rows = [(watch, watch_observation(watch),
             watch.last_scheduled_at + timedelta(hours=membership.project.monitoring_interval_hours)
             if watch.last_scheduled_at and membership.project.monitoring_interval_hours else None)
            for watch in watches.items]
    return render_template("projects/tracking.html", project=membership.project, membership=membership,
                           watches=watches, rows=rows)


@projects_bp.route("/<uuid:project_id>/tracking/settings", methods=["POST"])
@login_required
def tracking_settings(project_id):
    project_id = str(project_id)
    _require_project_owner(project_id)
    project = Project.query.filter_by(id=project_id).with_for_update().first_or_404()
    if request.form.get("enabled") == "yes":
        try:
            interval = int(request.form.get("interval_hours", ""))
        except ValueError:
            interval = 0
        if not 1 <= interval <= 720:
            flash("Monitoring interval must be between 1 and 720 hours.", "error")
            return redirect(url_for("projects.tracking", project_id=project_id))
        project.monitoring_interval_hours = interval
    else:
        project.monitoring_interval_hours = None
    db.session.commit()
    audit_log("tracking_settings_updated", f"project_id={project_id} enabled={project.monitoring_interval_hours is not None}")
    flash("Monitoring settings updated.", "success")
    return redirect(url_for("projects.tracking", project_id=project_id))


@projects_bp.route("/<uuid:project_id>/tracking/results/<int:result_id>", methods=["POST"])
@login_required
@limiter.limit("60/hour")
def track_result(project_id, result_id):
    from web.models.scan import ScanResult
    from web.models.tracked_finding import TrackedFinding
    from web.scans.monitoring import validated_identity

    project_id = str(project_id)
    if current_user.role not in ("workspace_owner", "admin", "analyst"):
        abort(403)
    project_membership(current_user.id, project_id, "analyst")
    Project.query.filter_by(id=project_id).with_for_update().first_or_404()
    result = (ScanResult.query.join(Scan).filter(ScanResult.id == result_id, Scan.project_id == project_id)
              .first_or_404())
    scan = result.scan
    coverage = next((entry for entry in scan.coverage or [] if isinstance(entry, dict)
                     and entry.get("package_name") == result.package_name
                     and entry.get("package_version") == result.package_version
                     and entry.get("source") == result.source), None)
    ecosystem = coverage.get("ecosystem", "pypi") if coverage else None
    scope = coverage.get("scope") if coverage else None
    try:
        if (not result.vuln_id or result.vuln_id.strip().lower() in ("", "unknown")
                or len(result.vuln_id) > 100):
            raise ValueError("This finding has no usable advisory identifier.")
        name, version = validated_identity(ecosystem, result.package_name, result.package_version,
                                           result.source, scope)
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("scans.scan_detail", scan_id=scan.id, _anchor="findings"))
    identity = dict(project_id=project_id, ecosystem=ecosystem, package_name=name,
                    package_version=version, source=result.source, vuln_id=result.vuln_id)
    if TrackedFinding.query.filter_by(**identity).first():
        flash("This finding is already tracked in the project.", "info")
    else:
        db.session.add(TrackedFinding(**identity, scope=scope, created_by=current_user.id,
                                      initial_scan_id=scan.id, initial_severity=result.severity,
                                      initial_cvss=result.cvss_score))
        db.session.commit()
        audit_log("finding_tracking_started", f"project_id={project_id} scan_id={scan.id} result_id={result.id}")
        flash("Finding added to project tracking. Configure the schedule to enable checks.", "success")
    return redirect(url_for("projects.tracking", project_id=project_id))


@projects_bp.route("/<uuid:project_id>/tracking/<int:watch_id>/remove", methods=["POST"])
@login_required
def remove_tracking(project_id, watch_id):
    from web.models.tracked_finding import TrackedFinding, TrackingCheck

    project_id = str(project_id)
    if current_user.role not in ("workspace_owner", "admin", "analyst"):
        abort(403)
    project_membership(current_user.id, project_id, "analyst")
    Project.query.filter_by(id=project_id).with_for_update().first_or_404()
    watch = TrackedFinding.query.filter_by(id=watch_id, project_id=project_id).with_for_update().first_or_404()
    TrackingCheck.query.filter_by(tracked_finding_id=watch.id).delete(synchronize_session=False)
    db.session.delete(watch)
    db.session.commit()
    audit_log("finding_tracking_stopped", f"project_id={project_id} watch_id={watch_id}")
    flash("Tracking stopped; existing scans remain in the project.", "success")
    return redirect(url_for("projects.tracking", project_id=project_id))


@projects_bp.route("/<uuid:project_id>/sboms", methods=["POST"])
@login_required
@limiter.limit("30/hour")
def upload_sbom(project_id):
    from web.scans.sbom import MAX_SBOM_BYTES, parse_sbom

    project_id = str(project_id)
    if current_user.role not in ("workspace_owner", "admin", "analyst"):
        abort(403)
    project_membership(current_user.id, project_id, "analyst")
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        flash("Choose an SBOM file.", "error")
        return redirect(url_for("projects.detail", project_id=project_id, _anchor="project-sboms"))
    try:
        parsed = parse_sbom(uploaded.stream.read(MAX_SBOM_BYTES + 1), request.form.get("format"))
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("projects.detail", project_id=project_id, _anchor="project-sboms"))
    inventory = SBOMInventory(project_id=project_id, user_id=current_user.id, format=parsed.format,
                              version=parsed.version, components=parsed.components,
                              requirements=parsed.requirements, skipped=parsed.skipped)
    db.session.add(inventory)
    db.session.commit()
    audit_log("sbom_uploaded", f"project_id={project_id} inventory_id={inventory.id}")
    return redirect(url_for("projects.sbom_detail", project_id=project_id, inventory_id=inventory.id))


@projects_bp.route("/<uuid:project_id>/sboms/<int:inventory_id>")
@login_required
def sbom_detail(project_id, inventory_id):
    project_id = str(project_id)
    membership = project_membership(current_user.id, project_id)
    inventory = SBOMInventory.query.filter_by(id=inventory_id, project_id=project_id).first_or_404()
    scans = (Scan.visible_to(current_user).filter_by(project_id=project_id, sbom_id=inventory.id)
             .order_by(Scan.created_at.desc()).limit(20).all())
    page = request.args.get("page", 1, type=int)
    if page is None or page < 1:
        abort(404)
    pages = max(1, (len(inventory.components) + 49) // 50)
    if page > pages:
        abort(404)
    return render_template("projects/sbom_detail.html", project=membership.project,
                           membership=membership, inventory=inventory, scans=scans,
                           components=inventory.components[(page - 1) * 50:page * 50], page=page, pages=pages)


@projects_bp.route("/<uuid:project_id>/sboms/<int:inventory_id>/scan", methods=["POST"])
@login_required
@limiter.limit("30/hour")
def scan_sbom(project_id, inventory_id):
    from web.scans.jobs import QueueUnavailable, enqueue_scan
    from web.scans.tasks import execute_sbom_scan

    project_id = str(project_id)
    if current_user.role not in ("workspace_owner", "admin", "analyst"):
        abort(403)
    project_membership(current_user.id, project_id, "analyst")
    inventory = SBOMInventory.query.filter_by(id=inventory_id, project_id=project_id).first_or_404()
    if not inventory.requirements:
        flash("This SBOM has no analyzable Python or Composer packages.", "error")
        return redirect(url_for("projects.sbom_detail", project_id=project_id, inventory_id=inventory.id))
    scan = Scan(user_id=current_user.id, project_id=project_id, sbom_id=inventory.id,
                scan_type="sbom", packages_input=inventory.requirements, source="web", status="pending")
    if current_app.config["SCAN_ASYNC_WEB_ENABLED"]:
        try:
            enqueue_scan(scan)
        except QueueUnavailable as exc:
            db.session.rollback()
            flash(str(exc), "error")
            return redirect(url_for("projects.sbom_detail", project_id=project_id, inventory_id=inventory.id))
    else:
        db.session.add(scan)
        db.session.commit()
        try:
            execute_sbom_scan(scan, inventory.requirements)
        except Exception:
            current_app.logger.exception("SBOM scan %s failed", scan.id)
            flash("Scan execution failed.", "error")
            return redirect(url_for("projects.sbom_detail", project_id=project_id, inventory_id=inventory.id))
    audit_log("sbom_scan_started", f"project_id={project_id} inventory_id={inventory.id} scan_id={scan.id}")
    return redirect(url_for("scans.scan_detail", scan_id=scan.id))


@projects_bp.route("/<uuid:project_id>/members", methods=["POST"])
@login_required
@limiter.limit("30/hour")
def add_member(project_id):
    import re

    project_id = str(project_id)
    _require_project_owner(project_id)
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    role = request.form.get("role", "")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", username) or role not in ("viewer", "analyst"):
        flash("Provide a valid username and a viewer or analyst role.", "error")
        return redirect(url_for("projects.detail", project_id=project_id))
    user = User.query.filter_by(username=username).with_for_update().first()
    if user is None:
        errors = validate_password(password)
        if errors:
            for error in errors:
                flash(error, "error")
            return redirect(url_for("projects.detail", project_id=project_id))
        user = User(username=username, role=role)
        user.set_password(password)
        db.session.add(user)
        try:
            db.session.flush()
        except IntegrityError:
            db.session.rollback()
            flash("The user already exists.", "error")
            return redirect(url_for("projects.detail", project_id=project_id))
    elif not user.is_active:
        flash("This user cannot be added to the project.", "error")
        return redirect(url_for("projects.detail", project_id=project_id))
    elif password:
        flash("This username already exists. Use 'Add existing user'; their password will not change.", "error")
        return redirect(url_for("projects.detail", project_id=project_id))
    if ProjectMembership.query.filter_by(project_id=project_id, user_id=user.id).first():
        flash("This user already belongs to the project.", "error")
        return redirect(url_for("projects.detail", project_id=project_id))
    if role == "analyst" and user.role not in ("analyst", "workspace_owner", "admin"):
        flash("The user's global role does not permit analyst access; contact a global administrator.", "error")
        return redirect(url_for("projects.detail", project_id=project_id))
    db.session.add(ProjectMembership(project_id=project_id, user_id=user.id, role=role))
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("The user or membership already exists.", "error")
        return redirect(url_for("projects.detail", project_id=project_id))
    audit_log("project_member_added", f"project_id={project_id} user_id={user.id} role={role}", subject_id=user.id)
    return redirect(url_for("projects.detail", project_id=project_id))


@projects_bp.route("/<uuid:project_id>/members/<int:user_id>/remove", methods=["POST"])
@login_required
def remove_member(project_id, user_id):
    project_id = str(project_id)
    _require_project_owner(project_id)
    membership = ProjectMembership.query.filter_by(project_id=project_id, user_id=user_id).first_or_404()
    if membership.role == "owner":
        abort(403)
    APIToken.query.filter_by(project_id=project_id, user_id=user_id).delete(synchronize_session=False)
    db.session.delete(membership)
    db.session.commit()
    audit_log("project_member_removed", f"project_id={project_id} user_id={user_id}", subject_id=user_id)
    return redirect(url_for("projects.detail", project_id=project_id))


@projects_bp.route("/<uuid:project_id>/tokens", methods=["POST"])
@login_required
@limiter.limit("20/hour")
def create_token(project_id):
    project_id = str(project_id)
    membership = project_membership(current_user.id, project_id)
    name = request.form.get("name", "").strip()
    permissions = request.form.get("permissions", "")
    expiry = request.form.get("expires_in_days", "").strip()
    if not name or len(name) > 100 or permissions not in ("read", "write"):
        flash("Provide a token name and valid permissions.", "error")
        return redirect(url_for("projects.detail", project_id=project_id))
    if permissions == "write" and PROJECT_ROLES[membership.role] < PROJECT_ROLES["analyst"]:
        abort(403)
    expires_at = None
    if expiry:
        try:
            days = int(expiry)
            if not 1 <= days <= 3650:
                raise ValueError
            expires_at = datetime.utcnow() + timedelta(days=days)
        except ValueError:
            flash("Token expiry must be between 1 and 3650 days.", "error")
            return redirect(url_for("projects.detail", project_id=project_id))
    user = User.query.filter_by(id=current_user.id).populate_existing().with_for_update().one()
    if not user.is_active or session.get("_security_version", 0) != user.security_version:
        abort(403)
    raw_token = secrets.token_urlsafe(32)
    token = APIToken(user_id=current_user.id, project_id=project_id, name=name, permissions=permissions,
                     expires_at=expires_at, token_hash=bcrypt.generate_password_hash(raw_token).decode(),
                     token_fingerprint=_compute_token_fingerprint(raw_token))
    db.session.add(token)
    db.session.commit()
    audit_log("project_token_created", f"project_id={project_id} token_id={token.id}")
    response = current_app_response_token(membership.project, raw_token)
    return response


def current_app_response_token(project, token):
    from flask import make_response

    response = make_response(render_template("projects/token_created.html", project=project, token=token), 201)
    response.headers["Cache-Control"] = "no-store"
    return response


@projects_bp.route("/<uuid:project_id>/tokens/<int:token_id>/revoke", methods=["POST"])
@login_required
def revoke_token(project_id, token_id):
    project_id = str(project_id)
    project_membership(current_user.id, project_id)
    token = APIToken.query.filter_by(id=token_id, project_id=project_id, user_id=current_user.id).first_or_404()
    db.session.delete(token)
    db.session.commit()
    audit_log("project_token_revoked", f"project_id={project_id} token_id={token_id}")
    return redirect(url_for("projects.detail", project_id=project_id))

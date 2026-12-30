"""Project-scoped Inspector snapshot viewing and synchronization."""

from flask import abort, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from web.auth.decorators import role_required
from web.extensions import limiter
from web.inspector import inspector_bp
from web.inspector.access import authorized_account, serialize_snapshot
from web.inspector.service import queue_sync
from web.models.aws_account import AWSResourceGrant
from web.models.inspector import InspectorSync
from web.models.project import ProjectMembership
from web.projects.access import project_membership
from web.security import audit_log


@inspector_bp.route("/", methods=["GET"])
@login_required
@role_required("viewer")
def index():
    memberships = ProjectMembership.query.filter_by(user_id=current_user.id).all()
    project_id = request.args.get("project_id", "")
    account_id = request.args.get("account_id", "")
    accounts, sync, membership = [], None, None
    if project_id:
        membership = project_membership(current_user.id, project_id)
        grants = AWSResourceGrant.query.filter_by(project_id=project_id).all()
        accounts = list({grant.account.id: grant.account for grant in grants if grant.account.enabled}.values())
        if account_id:
            account, grants = authorized_account(project_id, account_id)
            latest = (InspectorSync.query.filter_by(aws_account_id=account.id)
                      .order_by(InspectorSync.created_at.desc(), InspectorSync.id.desc()).first())
            if latest:
                sync = serialize_snapshot(latest, account, grants, include_data=True)
    return render_template("inspector/index.html", memberships=memberships, membership=membership,
                           accounts=accounts, project_id=project_id, account_id=account_id, sync=sync)


@inspector_bp.route("/sync", methods=["POST"])
@login_required
@role_required("analyst")
@limiter.limit("10/hour")
def request_sync():
    project_id = request.form.get("project_id", "")
    project_membership(current_user.id, project_id, "analyst")
    account, _ = authorized_account(project_id, request.form.get("account_id", ""))
    sync = queue_sync(account, requested_by=current_user.id)
    audit_log("inspector_sync_requested", f"sync_id={sync.id} project_id={project_id}")
    flash("Inspector synchronization queued; the AWS worker must be running.", "info")
    return redirect(url_for("inspector.index", project_id=project_id, account_id=account.id))


@inspector_bp.route("/<int:sync_id>/json", methods=["GET"])
@login_required
@role_required("viewer")
def download_snapshot(sync_id):
    project_id = request.args.get("project_id", "")
    project_membership(current_user.id, project_id)
    sync = InspectorSync.query.filter_by(id=sync_id).first()
    if sync is None:
        abort(404)
    account, grants = authorized_account(project_id, sync.aws_account_id)
    return jsonify(serialize_snapshot(sync, account, grants, include_data=True))

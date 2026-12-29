"""Inspector snapshot viewing and manual synchronization."""

from flask import abort, flash, jsonify, redirect, render_template, url_for
from flask_login import current_user, login_required

from web.auth.decorators import role_required
from web.extensions import limiter
from web.inspector import inspector_bp
from web.inspector.service import configured_scope, queue_sync
from web.models.inspector import InspectorSync
from web.security import audit_log


@inspector_bp.route("/", methods=["GET"])
@login_required
@role_required("analyst")
def index():
    try:
        account, region = configured_scope()
    except ValueError as exc:
        return render_template("inspector/index.html", error=str(exc), sync=None)
    sync = (InspectorSync.query.filter_by(account_id=account, region=region)
            .order_by(InspectorSync.created_at.desc(), InspectorSync.id.desc()).first())
    return render_template("inspector/index.html", error=None, sync=sync, account=account, region=region)


@inspector_bp.route("/sync", methods=["POST"])
@login_required
@role_required("analyst")
@limiter.limit("10/hour")
def request_sync():
    try:
        account, region = configured_scope()
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("inspector.index"))
    sync = queue_sync(account, region, requested_by=current_user.id)
    audit_log("inspector_sync_requested", f"sync_id={sync.id}")
    flash("Inspector synchronization queued; the AWS worker must be running.", "info")
    return redirect(url_for("inspector.index"))


@inspector_bp.route("/<int:sync_id>/json", methods=["GET"])
@login_required
@role_required("analyst")
def download_snapshot(sync_id):
    try:
        account, region = configured_scope()
    except ValueError:
        abort(404)
    sync = InspectorSync.query.filter_by(id=sync_id, account_id=account, region=region).first_or_404()
    return jsonify({
        "id": sync.id, "account_id": sync.account_id, "region": sync.region,
        "status": sync.status, "created_at": sync.created_at.isoformat(),
        "completed_at": sync.completed_at.isoformat() if sync.completed_at else None,
        "findings": sync.findings, "coverage": sync.coverage, "errors": sync.errors,
    })

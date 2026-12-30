"""Global administration of accounts and user activity."""

import re
from datetime import datetime

from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload

from web.admin import admin_bp
from web.auth.decorators import role_required
from web.auth.routes import validate_password
from web.extensions import db, limiter
from web.models.activity import UserActivity
from web.models.project import Project, ProjectMembership
from web.models.user import User
from web.security import audit_log


ROLES = ("viewer", "analyst", "workspace_owner", "admin")


def _account_fields():
    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip() or None
    role = request.form.get("role", "")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", username):
        return None, "Username must use 1–80 letters, numbers, dots, underscores or hyphens."
    if email and (len(email) > 120 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)):
        return None, "Provide a valid email address of at most 120 characters."
    if role not in ROLES:
        return None, "Select a valid role."
    return (username, email, role), None


def _password():
    password = request.form.get("password", "")
    if password != request.form.get("password_confirm", ""):
        return None, "Passwords do not match."
    errors = validate_password(password)
    if errors:
        return None, " ".join(errors)
    return password, None


def _locked_user(user_id):
    # Lock active admins consistently so concurrent changes cannot remove the last one.
    admins = (User.query.filter_by(role="admin", disabled=False)
              .order_by(User.id).with_for_update().all())
    user = User.query.filter_by(id=user_id, deleted_at=None).with_for_update().first_or_404()
    return user, admins


@admin_bp.route("/users")
@login_required
@role_required("admin")
def users_index():
    search = request.args.get("q", "").strip()
    if len(search) > 100:
        abort(400)
    query = User.query.filter(User.deleted_at.is_(None))
    if search:
        query = query.filter(or_(User.username.icontains(search, autoescape=True),
                                 User.email.icontains(search, autoescape=True)))
    pagination = query.order_by(User.username, User.id).paginate(
        page=request.args.get("page", 1, type=int), per_page=20, error_out=False,
    )
    return render_template("admin/users.html", pagination=pagination, search=search, roles=ROLES,
                           now=datetime.utcnow())


@admin_bp.route("/users", methods=["POST"])
@login_required
@role_required("admin")
@limiter.limit("30/hour")
def create_user():
    fields, error = _account_fields()
    password, password_error = _password()
    if error or password_error:
        flash(error or password_error, "error")
        return redirect(url_for("admin.users_index"))
    username, email, role = fields
    user = User(username=username, email=email, role=role)
    user.set_password(password)
    db.session.add(user)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("Username or email already exists.", "error")
        return redirect(url_for("admin.users_index"))
    audit_log("admin_user_created", f"user_id={user.id}", subject_id=user.id)
    flash("User created.", "success")
    return redirect(url_for("admin.user_detail", user_id=user.id))


@admin_bp.route("/users/<int:user_id>")
@login_required
@role_required("admin")
def user_detail(user_id):
    user = User.query.filter_by(id=user_id, deleted_at=None).first_or_404()
    activities = (UserActivity.query.options(joinedload(UserActivity.actor), joinedload(UserActivity.subject))
                  .filter(or_(UserActivity.actor_id == user_id, UserActivity.subject_id == user_id))
                  .order_by(UserActivity.created_at.desc(), UserActivity.id.desc())
                  .paginate(page=request.args.get("page", 1, type=int), per_page=20, error_out=False))
    return render_template("admin/user_detail.html", user=user, roles=ROLES, activities=activities,
                           now=datetime.utcnow())


@admin_bp.route("/users/<int:user_id>/edit", methods=["POST"])
@login_required
@role_required("admin")
def update_user(user_id):
    fields, error = _account_fields()
    if error:
        flash(error, "error")
        return redirect(url_for("admin.user_detail", user_id=user_id))
    username, email, role = fields
    user, admins = _locked_user(user_id)
    if user.id == current_user.id and role != "admin":
        flash("You cannot remove your own global administrator role.", "error")
        return redirect(url_for("admin.user_detail", user_id=user_id))
    if user.role == "admin" and not user.disabled and role != "admin" and len(admins) <= 1:
        flash("At least one active global administrator is required.", "error")
        return redirect(url_for("admin.user_detail", user_id=user_id))
    user.username, user.email, user.role = username, email, role
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("Username or email already exists.", "error")
        return redirect(url_for("admin.user_detail", user_id=user_id))
    audit_log("admin_user_updated", f"user_id={user.id}", subject_id=user.id)
    flash("User updated.", "success")
    return redirect(url_for("admin.user_detail", user_id=user.id))


@admin_bp.route("/users/<int:user_id>/password", methods=["POST"])
@login_required
@role_required("admin")
@limiter.limit("30/hour")
def update_user_password(user_id):
    password, error = _password()
    if error:
        flash(error, "error")
        return redirect(url_for("admin.user_detail", user_id=user_id))
    user = User.query.filter_by(id=user_id, deleted_at=None).with_for_update().first_or_404()
    user.set_password(password)
    user.revoke_access()
    db.session.commit()
    audit_log("admin_user_password_reset", f"user_id={user.id}", subject_id=user.id)
    flash("Password updated. Existing sessions and API keys were revoked.", "success")
    return redirect(url_for("admin.user_detail", user_id=user.id))


@admin_bp.route("/users/<int:user_id>/block", methods=["POST"])
@login_required
@role_required("admin")
def block_user(user_id):
    user, admins = _locked_user(user_id)
    if user.id == current_user.id:
        flash("You cannot deactivate your own account.", "error")
        return redirect(url_for("admin.user_detail", user_id=user_id))
    if user.role == "admin" and not user.disabled and len(admins) <= 1:
        flash("At least one active global administrator is required.", "error")
        return redirect(url_for("admin.user_detail", user_id=user_id))
    if not user.disabled:
        user.disabled = True
        user.revoke_access()
        db.session.commit()
        audit_log("admin_user_blocked", f"user_id={user.id}", subject_id=user.id)
    flash("Account deactivated. Its sessions and API keys were revoked.", "success")
    return redirect(url_for("admin.user_detail", user_id=user.id))


@admin_bp.route("/users/<int:user_id>/unblock", methods=["POST"])
@login_required
@role_required("admin")
def unblock_user(user_id):
    user = User.query.filter_by(id=user_id, deleted_at=None).with_for_update().first_or_404()
    user.disabled = False
    user.locked_until = None
    user.failed_login_attempts = 0
    db.session.commit()
    audit_log("admin_user_unblocked", f"user_id={user.id}", subject_id=user.id)
    flash("Account reactivated and login lock cleared. Revoked API keys are not restored.", "success")
    return redirect(url_for("admin.user_detail", user_id=user.id))


@admin_bp.route("/users/<int:user_id>/delete", methods=["POST"])
@login_required
@role_required("admin")
def delete_user(user_id):
    user, admins = _locked_user(user_id)
    if user.id == current_user.id:
        flash("You cannot remove your own account.", "error")
        return redirect(url_for("admin.user_detail", user_id=user_id))
    if user.role == "admin" and not user.disabled and len(admins) <= 1:
        flash("At least one active global administrator is required.", "error")
        return redirect(url_for("admin.user_detail", user_id=user_id))
    if Project.query.filter_by(owner_id=user.id).first():
        flash("Transfer or delete this user's projects before removing the account.", "error")
        return redirect(url_for("admin.user_detail", user_id=user_id))
    user.disabled = True
    user.deleted_at = datetime.utcnow()
    user.revoke_access()
    ProjectMembership.query.filter_by(user_id=user.id).delete(synchronize_session=False)
    db.session.commit()
    audit_log("admin_user_deleted", f"user_id={user.id}", subject_id=user.id)
    flash("User removed. Access was revoked and historical records were retained.", "success")
    return redirect(url_for("admin.users_index"))

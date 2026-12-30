"""Admin routes — application settings and token management."""

from flask import render_template, request, redirect, url_for, flash, jsonify
from flask_login import login_required, current_user

from web.admin import admin_bp
from web.auth.decorators import role_required
from web.models.settings import AppSetting
from web.models.aws_account import AWSAccount, AWSResourceGrant
from web.extensions import db
from web.security import audit_log


AI_SETTINGS_KEYS = {
    "ai_provider": "AI Provider",
    "openai_api_key": "OpenAI API Key",
    "gemini_api_key": "Gemini API Key",
    "anthropic_api_key": "Anthropic API Key",
}


@admin_bp.route("/settings", methods=["GET"])
@login_required
@role_required("admin")
def settings():
    """Show the admin settings page."""
    from web.ai.providers import get_ai_provider_name

    current_provider = get_ai_provider_name() or ""
    # Show masked keys (only last 4 chars)
    keys_status = {}
    for key in ("openai_api_key", "gemini_api_key", "anthropic_api_key"):
        val = AppSetting.get(key)
        if val:
            keys_status[key] = f"***{val[-4:]}"
        else:
            keys_status[key] = ""

    return render_template(
        "admin/settings.html",
        current_provider=current_provider,
        keys_status=keys_status,
        registration_state=AppSetting.registration_state(),
    )


@admin_bp.route("/settings/registration", methods=["POST"])
@login_required
@role_required("admin")
def update_registration():
    """Control public self-registration without affecting project invitations."""
    from flask import abort

    value = request.form.get("registration_enabled")
    if value not in ("true", "false"):
        abort(400)
    AppSetting.set("registration_enabled", value, user_id=current_user.id)
    audit_log("public_registration_updated", f"enabled={value}")
    flash("Public registration settings updated.", "success")
    return redirect(url_for("admin.settings"))


@admin_bp.route("/settings", methods=["POST"])
@login_required
@role_required("admin")
def update_settings():
    """Update AI provider settings."""
    provider = request.form.get("ai_provider", "").strip().lower()
    openai_key = request.form.get("openai_api_key", "").strip()
    gemini_key = request.form.get("gemini_api_key", "").strip()
    anthropic_key = request.form.get("anthropic_api_key", "").strip()

    # Validate provider choice
    valid_providers = ("openai", "gemini", "claude", "")
    if provider not in valid_providers:
        flash("Invalid AI provider selection.", "error")
        return redirect(url_for("admin.settings"))

    AppSetting.set("ai_provider", provider, user_id=current_user.id)

    # Save keys (only update if a new value is provided, skip if left blank)
    if openai_key:
        AppSetting.set("openai_api_key", openai_key, user_id=current_user.id)
    if gemini_key:
        AppSetting.set("gemini_api_key", gemini_key, user_id=current_user.id)
    if anthropic_key:
        AppSetting.set("anthropic_api_key", anthropic_key, user_id=current_user.id)

    audit_log("ai_settings_updated")
    flash("AI settings updated successfully.", "success")
    return redirect(url_for("admin.settings"))


@admin_bp.route("/settings/clear-key/<key_name>", methods=["POST"])
@login_required
@role_required("admin")
def clear_key(key_name: str):
    """Remove a specific API key from the database."""
    if key_name not in ("openai_api_key", "gemini_api_key", "anthropic_api_key"):
        flash("Invalid key.", "error")
        return redirect(url_for("admin.settings"))

    AppSetting.delete(key_name)
    audit_log("ai_key_removed", f"key_name={key_name}")
    flash(f"{key_name} removed. Will fall back to .env if configured.", "success")
    return redirect(url_for("admin.settings"))


# ---------------------------------------------------------------------------
# API Token Management
# ---------------------------------------------------------------------------


@admin_bp.route("/tokens", methods=["GET"])
@login_required
@role_required("admin")
def tokens():
    return redirect(url_for("projects.index"))


@admin_bp.route("/tokens", methods=["POST"])
@login_required
@role_required("admin")
def create_token():
    return jsonify({"error": "Manage project-scoped tokens from the Projects page."}), 410


@admin_bp.route("/tokens/<int:token_id>/revoke", methods=["POST"])
@login_required
@role_required("admin")
def revoke_token(token_id: int):
    return jsonify({"error": "Manage project-scoped tokens from the Projects page."}), 410


@admin_bp.route("/aws", methods=["GET"])
@login_required
@role_required("admin")
def aws_accounts():
    return render_template("admin/aws.html", accounts=AWSAccount.query.all(), grants=AWSResourceGrant.query.all())


@admin_bp.route("/aws/accounts", methods=["POST"])
@login_required
@role_required("admin")
def add_aws_account():
    import re
    from sqlalchemy.exc import IntegrityError

    account_id = request.form.get("account_id", "").strip()
    region = request.form.get("region", "").strip()
    role_arn = request.form.get("role_arn", "").strip()
    external_id = request.form.get("external_id", "").strip() or None
    role_pattern = rf"arn:(?:aws|aws-us-gov|aws-cn):iam::{account_id}:role/[A-Za-z0-9+=,.@_/-]{{1,512}}"
    if (not re.fullmatch(r"[0-9]{12}", account_id)
            or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+){2,5}", region)
            or not re.fullmatch(role_pattern, role_arn)
            or (external_id and not re.fullmatch(r"[A-Za-z0-9+=,.@:/_-]{2,1224}", external_id))):
        flash("Provide a valid account ID, region, matching IAM role ARN and external ID.", "error")
        return redirect(url_for("admin.aws_accounts"))
    account = AWSAccount(account_id=account_id, region=region, role_arn=role_arn,
                         external_id=external_id, enabled=True)
    db.session.add(account)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("An account in this region already exists.", "error")
        return redirect(url_for("admin.aws_accounts"))
    audit_log("aws_account_added", f"aws_account_id={account.id}")
    flash("AWS account connection added.", "success")
    return redirect(url_for("admin.aws_accounts"))


@admin_bp.route("/aws/grants", methods=["POST"])
@login_required
@role_required("admin")
def grant_aws_resource():
    import re
    from uuid import UUID
    from sqlalchemy.exc import IntegrityError
    from web.models.project import Project

    try:
        project_id = str(UUID(request.form.get("project_id", "")))
        account_id = str(UUID(request.form.get("account_id", "")))
    except ValueError:
        flash("Provide valid project and account IDs.", "error")
        return redirect(url_for("admin.aws_accounts"))
    project = db.session.get(Project, project_id)
    account = db.session.get(AWSAccount, account_id)
    resource_type = request.form.get("resource_type", "")
    resource_id = request.form.get("resource_id", "").strip()
    valid = False
    if account is not None and resource_type == "AWS_EC2_INSTANCE":
        valid = bool(re.fullmatch(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})", resource_id))
    elif account is not None and resource_type == "AWS_LAMBDA_FUNCTION":
        pattern = (rf"arn:(?:aws|aws-us-gov|aws-cn):lambda:{re.escape(account.region)}:{account.account_id}:"
                   r"function:[A-Za-z0-9_.-]+(?::(?:\$LATEST|[A-Za-z0-9_-]+))?")
        valid = bool(re.fullmatch(pattern, resource_id))
    elif account is not None and resource_type in ("AWS_ECR_CONTAINER_IMAGE", "AWS_ECR_REPOSITORY"):
        pattern = (rf"arn:(?:aws|aws-us-gov|aws-cn):ecr:{re.escape(account.region)}:{account.account_id}:"
                   r"repository/[a-zA-Z0-9._/-]+(?::[a-zA-Z0-9._-]+)?")
        valid = bool(re.fullmatch(pattern, resource_id))
    if project is None or account is None or not valid or len(resource_id) > 1024:
        flash("Provide an existing project, account and an exact resource ID in that account and region.", "error")
        return redirect(url_for("admin.aws_accounts"))
    grant = AWSResourceGrant(project_id=project_id, aws_account_id=account_id,
                             resource_type=resource_type, resource_id=resource_id)
    db.session.add(grant)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("This resource grant already exists.", "error")
        return redirect(url_for("admin.aws_accounts"))
    audit_log("aws_resource_granted", f"grant_id={grant.id} project_id={project_id} aws_account_id={account_id}")
    flash("Resource granted to project.", "success")
    return redirect(url_for("admin.aws_accounts"))


@admin_bp.route("/aws/grants/<int:grant_id>/revoke", methods=["POST"])
@login_required
@role_required("admin")
def revoke_aws_grant(grant_id):
    grant = db.session.get(AWSResourceGrant, grant_id)
    if grant is None:
        from flask import abort
        abort(404)
    details = f"grant_id={grant.id} project_id={grant.project_id} aws_account_id={grant.aws_account_id}"
    db.session.delete(grant)
    db.session.commit()
    audit_log("aws_resource_revoked", details)
    return redirect(url_for("admin.aws_accounts"))

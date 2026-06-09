"""Admin routes — application settings and token management."""

import secrets
from datetime import datetime, timedelta

from flask import render_template, request, redirect, url_for, flash, jsonify
from flask_login import login_required, current_user

from web.admin import admin_bp
from web.auth.decorators import role_required
from web.extensions import db, bcrypt
from web.models.settings import AppSetting
from web.models.user import APIToken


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
    current_provider = AppSetting.get("ai_provider", "")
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
    )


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

    # Save provider
    if provider:
        AppSetting.set("ai_provider", provider, user_id=current_user.id)
    else:
        AppSetting.delete("ai_provider")

    # Save keys (only update if a new value is provided, skip if left blank)
    if openai_key:
        AppSetting.set("openai_api_key", openai_key, user_id=current_user.id)
    if gemini_key:
        AppSetting.set("gemini_api_key", gemini_key, user_id=current_user.id)
    if anthropic_key:
        AppSetting.set("anthropic_api_key", anthropic_key, user_id=current_user.id)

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
    flash(f"{key_name} removed. Will fall back to .env if configured.", "success")
    return redirect(url_for("admin.settings"))


# ---------------------------------------------------------------------------
# API Token Management
# ---------------------------------------------------------------------------


@admin_bp.route("/tokens", methods=["GET"])
@login_required
@role_required("admin")
def tokens():
    """Show the API tokens management page."""
    all_tokens = APIToken.query.order_by(APIToken.created_at.desc()).all()
    return render_template("admin/tokens.html", tokens=all_tokens, now=datetime.utcnow())


@admin_bp.route("/tokens", methods=["POST"])
@login_required
@role_required("admin")
def create_token():
    """Create a new API token from the web UI."""
    name = request.form.get("name", "").strip()
    permissions = request.form.get("permissions", "read").strip()
    expires_in_days = request.form.get("expires_in_days", "").strip()

    if not name:
        flash("Token name is required.", "error")
        return redirect(url_for("admin.tokens"))

    if permissions not in ("read", "write", "admin"):
        flash("Invalid permissions. Must be read, write, or admin.", "error")
        return redirect(url_for("admin.tokens"))

    # Generate secure token
    raw_token = secrets.token_urlsafe(32)
    token_hash = bcrypt.generate_password_hash(raw_token).decode("utf-8")

    # Compute fingerprint for fast lookup (OWASP A07 - avoid timing attacks)
    import hashlib
    token_fingerprint = hashlib.sha256(raw_token.encode()).hexdigest()[:8]

    expires_at = None
    if expires_in_days:
        try:
            expires_at = datetime.utcnow() + timedelta(days=int(expires_in_days))
        except (ValueError, TypeError):
            flash("expires_in_days must be a number.", "error")
            return redirect(url_for("admin.tokens"))

    token = APIToken(
        user_id=current_user.id,
        token_hash=token_hash,
        token_fingerprint=token_fingerprint,
        name=name,
        permissions=permissions,
        expires_at=expires_at,
    )
    db.session.add(token)
    db.session.commit()

    # Flash the raw token (shown only once)
    flash(f"Token created! Copy it now (shown only once): {raw_token}", "success")
    return redirect(url_for("admin.tokens"))


@admin_bp.route("/tokens/<int:token_id>/revoke", methods=["POST"])
@login_required
@role_required("admin")
def revoke_token(token_id: int):
    """Revoke (delete) an API token."""
    token = APIToken.query.get(token_id)
    if token is None:
        flash("Token not found.", "error")
        return redirect(url_for("admin.tokens"))

    db.session.delete(token)
    db.session.commit()
    flash(f"Token '{token.name}' revoked.", "success")
    return redirect(url_for("admin.tokens"))

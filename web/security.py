"""Security middleware and utilities.

Implements:
- Security headers (CSP, HSTS, X-Frame-Options, etc.)
- Input validation and sanitization
- Request size limits
- CSRF protection for state-changing requests
- Audit logging for sensitive actions
"""

import re
import logging
from datetime import datetime
from functools import wraps

from flask import request, abort, g, current_app
from flask_login import current_user

# Audit logger
audit_logger = logging.getLogger("vulnthree.audit")
audit_logger.setLevel(logging.INFO)


# ---------------------------------------------------------------------------
# Security Headers
# ---------------------------------------------------------------------------

def register_security_headers(app):
    """Register after_request handler to add security headers."""

    @app.after_request
    def set_security_headers(response):
        # Prevent clickjacking
        response.headers["X-Frame-Options"] = "DENY"
        # Prevent MIME sniffing
        response.headers["X-Content-Type-Options"] = "nosniff"
        # XSS protection (legacy browsers)
        response.headers["X-XSS-Protection"] = "1; mode=block"
        # Referrer policy
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        # Permissions policy
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        # HSTS (only in production)
        if not current_app.debug:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        # Content Security Policy
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://unpkg.com; "
            "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; "
            "font-src 'self' https://cdnjs.cloudflare.com; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self';"
        )
        # Strip server identity headers (OWASP A02)
        response.headers.pop("Server", None)
        response.headers.pop("X-Powered-By", None)
        # Cache control for authenticated pages
        if hasattr(g, "user") or (current_user and current_user.is_authenticated):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response.headers["Pragma"] = "no-cache"

        return response


# ---------------------------------------------------------------------------
# Input Validation
# ---------------------------------------------------------------------------

# Allowed characters in package names (PyPI spec)
PACKAGE_NAME_REGEX = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$")
VERSION_REGEX = re.compile(r"^[0-9][a-zA-Z0-9.*+!,<>=~\-]*$")
MAX_PACKAGE_NAME_LENGTH = 128
MAX_VERSION_LENGTH = 64
MAX_REQUIREMENTS_LENGTH = 50000  # 50KB max for requirements content
MAX_REQUIREMENTS_LINES = 500


def validate_package_name(name: str) -> str | None:
    """Validate and sanitize a package name. Returns cleaned name or None if invalid."""
    if not name or not isinstance(name, str):
        return None
    name = name.strip()
    if len(name) > MAX_PACKAGE_NAME_LENGTH:
        return None
    if not PACKAGE_NAME_REGEX.match(name):
        return None
    return name


def validate_version(version: str) -> str | None:
    """Validate a version string. Returns cleaned version or None if invalid."""
    if not version or not isinstance(version, str):
        return None
    version = version.strip()
    if len(version) > MAX_VERSION_LENGTH:
        return None
    from packaging.version import InvalidVersion, Version
    try:
        Version(version)
    except InvalidVersion:
        return None
    return version


def validate_requirements_content(content: str) -> tuple[str | None, str | None]:
    """Validate requirements.txt content.
    
    Returns (cleaned_content, error_message).
    """
    if not content or not isinstance(content, str):
        return None, "Requirements content is required."
    
    if len(content) > MAX_REQUIREMENTS_LENGTH:
        return None, f"Requirements content exceeds maximum size ({MAX_REQUIREMENTS_LENGTH} bytes)."
    
    lines = content.splitlines()
    if len(lines) > MAX_REQUIREMENTS_LINES:
        return None, f"Too many lines (max {MAX_REQUIREMENTS_LINES})."
    
    from core.requirements import parse_pinned_requirements
    try:
        parse_pinned_requirements(content)
    except ValueError as exc:
        return None, str(exc)
    return content, None


# ---------------------------------------------------------------------------
# File Upload Validation
# ---------------------------------------------------------------------------

MAX_UPLOAD_SIZE = 50 * 1024 * 1024  # 50MB
ALLOWED_UPLOAD_EXTENSIONS = {".zip"}


def validate_upload_file(file_storage) -> tuple[bool, str | None]:
    """Validate an uploaded file.
    
    Returns (is_valid, error_message).
    """
    if not file_storage or not file_storage.filename:
        return False, "No file uploaded."
    
    filename = file_storage.filename.lower()
    ext = "." + filename.rsplit(".", 1)[-1] if "." in filename else ""
    
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        return False, f"File type not allowed. Accepted: {', '.join(ALLOWED_UPLOAD_EXTENSIONS)}"
    
    # Check file size (read content-length or seek to end)
    file_storage.seek(0, 2)  # Seek to end
    size = file_storage.tell()
    file_storage.seek(0)  # Reset
    
    if size > MAX_UPLOAD_SIZE:
        return False, f"File too large (max {MAX_UPLOAD_SIZE // (1024*1024)}MB)."
    
    if size == 0:
        return False, "File is empty."
    
    return True, None


# ---------------------------------------------------------------------------
# Audit Logging
# ---------------------------------------------------------------------------

def audit_log(action: str, details: str = "", success: bool = True, *, subject_id: int | None = None):
    """Log a security-relevant action."""
    user = "anonymous"
    actor_id = None
    if getattr(g, "api_user", None) is not None:
        user = g.api_user.username
        actor_id = g.api_user.id
    elif current_user and current_user.is_authenticated:
        user = current_user.username
        actor_id = current_user.id
    
    ip = request.remote_addr or "unknown"
    status = "SUCCESS" if success else "FAILURE"
    
    safe = lambda value: value.encode("unicode_escape").decode("ascii")
    audit_logger.info("[AUDIT] [%s] user=%s ip=%s action=%s %s",
                      status, safe(user), safe(ip), safe(action), safe(details))
    if actor_id is not None or subject_id is not None:
        from web.extensions import db
        from web.models.activity import UserActivity

        with db.engine.begin() as connection:
            connection.execute(UserActivity.__table__.insert().values(
                actor_id=actor_id, subject_id=subject_id, action=action, success=success,
                created_at=datetime.utcnow(),
            ))


# ---------------------------------------------------------------------------
# Request Size Limit
# ---------------------------------------------------------------------------

def register_request_limits(app):
    """Enforce request body size limits."""
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_SIZE

    @app.before_request
    def check_content_length():
        """Reject oversized requests early."""
        if request.content_length and request.content_length > MAX_UPLOAD_SIZE:
            abort(413, description="Request body too large.")


# ---------------------------------------------------------------------------
# Error Handlers (OWASP A02 — no stack traces in production)
# ---------------------------------------------------------------------------

def register_error_handlers(app):
    """Register custom error handlers that don't leak internal details."""
    from flask import render_template, jsonify
    from flask_wtf.csrf import CSRFError

    def _is_json_request():
        return (
            request.accept_mimetypes.best == "application/json"
            or request.path.startswith("/api/")
        )

    @app.errorhandler(400)
    def bad_request(e):
        if _is_json_request():
            return jsonify({"error": "Bad request."}), 400
        return render_template("errors/400.html"), 400

    @app.errorhandler(CSRFError)
    def csrf_error(e):
        if request.headers.get("HX-Request") and request.path.startswith("/scans/"):
            return render_template(
                "partials/scan_result.html",
                error="Security token missing or expired. Refresh the page and try again.",
            ), 400
        return bad_request(e)

    @app.errorhandler(401)
    def unauthorized(e):
        if _is_json_request():
            return jsonify({"error": "Authentication required."}), 401
        from flask import redirect, url_for
        return redirect(url_for("auth.login"))

    @app.errorhandler(403)
    def forbidden(e):
        if _is_json_request():
            return jsonify({"error": "Access denied."}), 403
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(e):
        if _is_json_request():
            return jsonify({"error": "Resource not found."}), 404
        return render_template("errors/404.html"), 404

    @app.errorhandler(413)
    def payload_too_large(e):
        if _is_json_request():
            return jsonify({"error": "Request payload too large."}), 413
        return render_template("errors/413.html"), 413

    @app.errorhandler(429)
    def rate_limited(e):
        if _is_json_request():
            return jsonify({"error": "Rate limit exceeded. Try again later."}), 429
        return render_template("errors/429.html"), 429

    @app.errorhandler(500)
    def internal_error(e):
        # Log the real error internally but never expose it to the client
        current_app.logger.error(f"Internal error: {e}", exc_info=True)
        if _is_json_request():
            return jsonify({"error": "Internal server error."}), 500
        return render_template("errors/500.html"), 500

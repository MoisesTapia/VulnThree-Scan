"""Auth routes — login, register, logout, and API token management."""

import re
import secrets
from datetime import datetime, timedelta

from flask import current_app, render_template, redirect, url_for, request, flash, jsonify, session
from flask_login import login_user, logout_user, login_required, current_user

from web.auth import auth_bp
from web.auth.decorators import role_required
from web.extensions import db, bcrypt, limiter
from web.security import audit_log


# --- Password validation ---

def validate_password(password: str) -> list[str]:
    """Validate password meets security requirements.

    Requirements: 12+ chars, at least one uppercase, one number, one special char.
    Returns list of error messages (empty if valid).
    """
    errors = []
    if len(password) < 12:
        errors.append("Password must be at least 12 characters long.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must contain at least one uppercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password must contain at least one number.")
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>\-_=+\[\]\\/'`~;]", password):
        errors.append("Password must contain at least one special character.")
    return errors


def check_password_breach(password: str) -> bool:
    """Check if password has been found in known data breaches.

    Uses HaveIBeenPwned k-Anonymity API (only sends first 5 chars of SHA-1 hash).
    Returns True if breached, False if safe or if check fails (fail-open).
    """
    import hashlib
    import requests as http_requests

    try:
        sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]

        resp = http_requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            timeout=3,
            headers={"Add-Padding": "true"},
        )
        if resp.status_code != 200:
            return False  # Fail open — don't block registration if API is down

        for line in resp.text.splitlines():
            parts = line.split(":")
            if len(parts) == 2 and parts[0] == suffix:
                count = int(parts[1])
                if count > 0:
                    return True
        return False
    except Exception:
        return False  # Fail open


# --- Account lockout helpers ---

LOCKOUT_THRESHOLD = 5
LOCKOUT_DURATION_MINUTES = 15


def _is_locked(user) -> bool:
    """Check if the user account is currently locked."""
    if user.locked_until and user.locked_until > datetime.utcnow():
        return True
    return False


def _record_failed_attempt(user) -> None:
    """Increment failed login counter and lock if threshold reached."""
    user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
    if user.failed_login_attempts >= LOCKOUT_THRESHOLD:
        user.locked_until = datetime.utcnow() + timedelta(minutes=LOCKOUT_DURATION_MINUTES)
    db.session.commit()


def _reset_failed_attempts(user) -> None:
    """Reset failed login attempts on successful login."""
    user.failed_login_attempts = 0
    user.locked_until = None
    db.session.commit()


# --- Routes ---

@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("5/minute")
def register():
    """Register a new user account."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        from web.models.user import User

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip() or None
        password = request.form.get("password", "")
        password_confirm = request.form.get("password_confirm", "")

        # Basic field validation
        if not username:
            flash("Username is required.", "error")
            return render_template("register.html"), 400

        # Username format validation (prevent log injection, XSS)
        if len(username) > 80 or not re.match(r"^[a-zA-Z0-9_.\-]+$", username):
            flash("Username must be 1-80 characters, using only letters, numbers, underscore, dot, or hyphen.", "error")
            return render_template("register.html"), 400

        # Email format validation
        if email and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            flash("Invalid email format.", "error")
            return render_template("register.html"), 400

        if password != password_confirm:
            flash("Passwords do not match.", "error")
            return render_template("register.html"), 400

        # Password strength validation
        pwd_errors = validate_password(password)
        if pwd_errors:
            for err in pwd_errors:
                flash(err, "error")
            return render_template("register.html"), 400

        # Check for compromised password (OWASP A07)
        if check_password_breach(password):
            flash("This password has been found in a known data breach. Please choose a different password.", "error")
            return render_template("register.html"), 400

        # Check for existing user
        if User.query.filter(
            (User.username == username) | (User.email == email)
        ).first():
            flash("Username or email already exists.", "error")
            return render_template("register.html"), 409

        # Create user with bcrypt-hashed password
        user = User(username=username, email=email, role="viewer")
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10/minute")
def login():
    """Authenticate user with lockout protection."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        from web.models.user import User

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()

        # Generic error to avoid user enumeration
        invalid_msg = "Invalid username or password."

        if user is None:
            # Prevent timing attack: do a dummy bcrypt check even if user doesn't exist
            bcrypt.generate_password_hash("dummy-timing-equalization")
            audit_log("login_failed", f"username={username} (not found)", success=False)
            flash(invalid_msg, "error")
            return render_template("login.html"), 401

        # Check if account is locked
        if _is_locked(user):
            remaining = int((user.locked_until - datetime.utcnow()).total_seconds() / 60) + 1
            flash(
                f"Account is locked. Try again in {remaining} minute(s).",
                "error",
            )
            return render_template("login.html"), 423

        # Verify password
        if not user.check_password(password):
            _record_failed_attempt(user)
            audit_log("login_failed", f"username={username}", success=False)
            flash(invalid_msg, "error")
            return render_template("login.html"), 401

        # Successful login
        _reset_failed_attempts(user)
        store = current_app.extensions["browser_session_store"]
        session_id = store.create(user.id, int(current_app.permanent_session_lifetime.total_seconds()))
        login_user(user)
        session.permanent = True
        session["_browser_session_id"] = session_id
        audit_log("login", f"username={username}")

        # Open redirect prevention: only allow relative URLs
        next_page = request.args.get("next", "")
        if next_page and (not next_page.startswith("/") or next_page.startswith("//")):
            next_page = None

        return redirect(next_page or url_for("dashboard.index"))

    return render_template("login.html")


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Log out the current user."""
    current_app.extensions["browser_session_store"].revoke(session["_browser_session_id"])
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))


# --- API Token Management (admin only) ---

@auth_bp.route("/tokens", methods=["GET"])
@login_required
@role_required("admin")
def list_tokens():
    """List all API tokens for the current user (admin view)."""
    from web.models.user import APIToken

    tokens = APIToken.query.all()
    result = [
        {
            "id": t.id,
            "name": t.name,
            "user_id": t.user_id,
            "permissions": t.permissions,
            "expires_at": t.expires_at.isoformat() if t.expires_at else None,
            "last_used_at": t.last_used_at.isoformat() if t.last_used_at else None,
            "created_at": t.created_at.isoformat() if t.created_at else None,
        }
        for t in tokens
    ]
    return jsonify(result), 200


@auth_bp.route("/tokens", methods=["POST"])
@login_required
@role_required("admin")
def create_token():
    """Create a new API token. Returns the raw token once (cannot be retrieved again)."""
    from web.models.user import APIToken

    data = request.get_json(silent=True) or {}
    name = data.get("name", "").strip()
    permissions = data.get("permissions", "read")
    expires_in_days = data.get("expires_in_days")

    if not name:
        return jsonify({"error": "Token name is required."}), 400

    if permissions not in ("read", "write", "admin"):
        return jsonify({"error": "Permissions must be one of: read, write, admin."}), 400

    # Generate a secure random token
    raw_token = secrets.token_urlsafe(32)

    # Hash for storage
    token_hash = bcrypt.generate_password_hash(raw_token).decode("utf-8")

    # Fingerprint for fast lookup (OWASP A07)
    import hashlib
    token_fingerprint = hashlib.sha256(raw_token.encode()).hexdigest()[:8]

    expires_at = None
    if expires_in_days:
        try:
            expires_at = datetime.utcnow() + timedelta(days=int(expires_in_days))
        except (ValueError, TypeError):
            return jsonify({"error": "expires_in_days must be an integer."}), 400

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

    return jsonify({
        "id": token.id,
        "name": token.name,
        "token": raw_token,  # Only shown once
        "permissions": token.permissions,
        "expires_at": token.expires_at.isoformat() if token.expires_at else None,
    }), 201


@auth_bp.route("/tokens/<int:token_id>", methods=["DELETE"])
@login_required
@role_required("admin")
def revoke_token(token_id: int):
    """Revoke (delete) an API token."""
    from web.models.user import APIToken

    token = APIToken.query.get(token_id)
    if token is None:
        return jsonify({"error": "Token not found."}), 404

    db.session.delete(token)
    db.session.commit()

    return jsonify({"message": "Token revoked."}), 200

"""Auth routes — login, register, logout, and API token management."""

import re
from datetime import datetime, timedelta
from urllib.parse import unquote, urlsplit

from flask import current_app, render_template, redirect, url_for, request, flash, jsonify, session
from flask_login import login_user, logout_user, login_required, current_user

from web.auth import auth_bp
from web.auth.decorators import role_required
from web.auth.sessions import (
    JWT_COOKIE, SESSION_LIFETIME, SESSION_MARKER_COOKIE, browser_cookie_name, issue_browser_token,
)
from web.extensions import db, bcrypt, limiter
from web.models.settings import AppSetting
from web.security import audit_log


# --- Password validation ---

def validate_password(password: str) -> list[str]:
    """Validate password meets security requirements.

    Requirements: 12+ chars, at most 72 UTF-8 bytes, uppercase, number and special char.
    Returns list of error messages (empty if valid).
    """
    errors = []
    if len(password) < 12:
        errors.append("Password must be at least 12 characters long.")
    if len(password.encode("utf-8")) > 72:
        errors.append("Password must not exceed 72 UTF-8 bytes.")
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


def _safe_next_page(value: str) -> bool:
    for candidate in (value, unquote(value)):
        if (not candidate.startswith("/") or candidate.startswith("//") or "\\" in candidate
                or any(ord(char) < 32 or ord(char) == 127 for char in candidate)):
            return False
        try:
            parts = urlsplit(candidate)
        except ValueError:
            return False
        if parts.scheme or parts.netloc:
            return False
    return True


def _is_locked(user) -> bool:
    """Check if the user account is currently locked."""
    if user.locked_until and user.locked_until > datetime.utcnow():
        return True
    return False


def _record_failed_attempt(user) -> None:
    """Increment failed login counter and lock if threshold reached."""
    if user.locked_until and user.locked_until <= datetime.utcnow():
        user.failed_login_attempts = 0
        user.locked_until = None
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

    if AppSetting.registration_state() != "true":
        return render_template("registration_disabled.html"), 403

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
        existing = User.query.filter_by(username=username).first()
        if existing is None and email is not None:
            existing = User.query.filter_by(email=email).first()
        if existing:
            flash("Username or email already exists.", "error")
            return render_template("register.html"), 409

        # Create user with bcrypt-hashed password
        user = User(username=username, email=email, role="workspace_owner")
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        audit_log("registration", subject_id=user.id)
        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10/minute")
def login():
    """Authenticate user with lockout protection."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    registration_enabled = AppSetting.registration_state() == "true"

    if request.method == "POST":
        from web.models.user import User

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = (User.query.filter_by(username=username).with_for_update().first()
                if re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", username) else None)

        # Generic error to avoid user enumeration
        invalid_msg = "Invalid username or password."

        if user is None or not user.is_active or _is_locked(user):
            user_id = user.id if user else None
            db.session.rollback()
            bcrypt.generate_password_hash("dummy-timing-equalization")
            audit_log("login_failed", f"username={username[:80]!r}", success=False,
                      subject_id=user_id)
            flash(invalid_msg, "error")
            return render_template("login.html", registration_enabled=registration_enabled), 401

        # Verify password
        if len(password.encode("utf-8")) > 72:
            bcrypt.generate_password_hash("dummy-timing-equalization")
            valid_password = False
        else:
            valid_password = user.check_password(password)
        if not valid_password:
            _record_failed_attempt(user)
            audit_log("login_failed", f"username={username!r}", success=False, subject_id=user.id)
            flash(invalid_msg, "error")
            return render_template("login.html", registration_enabled=registration_enabled), 401

        # Successful login
        security_version = user.security_version
        _reset_failed_attempts(user)
        store = current_app.extensions["browser_session_store"]
        session_id = store.create(user.id, SESSION_LIFETIME)
        token, expires_at = issue_browser_token(user.id, session_id, security_version)
        login_user(user)
        session.permanent = True
        session["_browser_session_id"] = session_id
        session["_security_version"] = security_version
        session["_session_expires_at"] = expires_at
        audit_log("login", f"username={username!r}")

        next_page = request.args.get("next", "")
        if not _safe_next_page(next_page):
            next_page = None

        response = redirect(next_page or url_for("dashboard.index"))
        cookie_options = {
            "secure": current_app.config["SESSION_COOKIE_SECURE"],
            "httponly": True,
            "samesite": "Lax",
            "path": "/",
        }
        response.set_cookie(browser_cookie_name(JWT_COOKIE), token, max_age=SESSION_LIFETIME, **cookie_options)
        response.set_cookie(browser_cookie_name(SESSION_MARKER_COOKIE), "1", **cookie_options)
        return response

    expired = (request.args.get("expired") == "1"
               or request.cookies.get(browser_cookie_name(SESSION_MARKER_COOKIE)) == "1")
    if expired:
        session.clear()
    response = current_app.make_response(render_template(
        "login.html", registration_enabled=registration_enabled, session_expired=expired,
    ))
    if expired:
        response.delete_cookie(browser_cookie_name(JWT_COOKIE), path="/", secure=current_app.config["SESSION_COOKIE_SECURE"])
        response.delete_cookie(browser_cookie_name(SESSION_MARKER_COOKIE), path="/", secure=current_app.config["SESSION_COOKIE_SECURE"])
    return response


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Log out the current user."""
    current_app.extensions["browser_session_store"].revoke(session["_browser_session_id"])
    audit_log("logout")
    logout_user()
    session.clear()
    flash("You have been logged out.", "info")
    response = redirect(url_for("auth.login"))
    response.delete_cookie(browser_cookie_name(JWT_COOKIE), path="/", secure=current_app.config["SESSION_COOKIE_SECURE"])
    response.delete_cookie(browser_cookie_name(SESSION_MARKER_COOKIE), path="/", secure=current_app.config["SESSION_COOKIE_SECURE"])
    return response


# --- API Token Management (admin only) ---

@auth_bp.route("/tokens", methods=["GET"])
@login_required
@role_required("admin")
def list_tokens():
    return jsonify({"error": "Manage project-scoped tokens from the Projects page."}), 410


@auth_bp.route("/tokens", methods=["POST"])
@login_required
@role_required("admin")
def create_token():
    return jsonify({"error": "Manage project-scoped tokens from the Projects page."}), 410


@auth_bp.route("/tokens/<int:token_id>", methods=["DELETE"])
@login_required
@role_required("admin")
def revoke_token(token_id: int):
    return jsonify({"error": "Manage project-scoped tokens from the Projects page."}), 410

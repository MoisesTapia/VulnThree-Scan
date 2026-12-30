"""RBAC decorators for role enforcement and API token authentication."""

import hashlib
import hmac
from datetime import datetime
from functools import wraps

from flask import abort, jsonify, request, g
from flask_login import current_user

from web.extensions import db, bcrypt


# Role hierarchy: admin > analyst > viewer
ROLE_HIERARCHY = {
    "admin": 3,
    "workspace_owner": 2,
    "analyst": 2,
    "viewer": 1,
}

TOKEN_PERMISSIONS = {
    "read": 1,
    "write": 2,
    "admin": 3,
}


def role_required(minimum_role: str):
    """Decorator that enforces a minimum role level.

    Usage:
        @role_required("analyst")
        def my_view():
            ...

    Role hierarchy: viewer < analyst < admin.
    Returns 403 if the user's role is insufficient.
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated:
                abort(401)

            user_level = ROLE_HIERARCHY.get(current_user.role, 0)
            required_level = ROLE_HIERARCHY.get(minimum_role, 0)

            if user_level < required_level:
                abort(403, description=f"Role '{minimum_role}' or higher is required.")

            return f(*args, **kwargs)
        return decorated_function
    return decorator


def _compute_token_fingerprint(raw_token: str) -> str:
    """Compute a fast SHA-256 fingerprint for token pre-filtering.

    This avoids doing expensive bcrypt checks against every token in the DB.
    We store a fingerprint (first 8 chars of SHA-256) alongside the bcrypt hash.
    """
    return hashlib.sha256(raw_token.encode()).hexdigest()[:8]


def api_token_required(required_permission: str):
    """Require a Bearer token and an owner role sufficient for the operation."""
    if required_permission not in TOKEN_PERMISSIONS:
        raise ValueError(f"Unknown API permission: {required_permission}")

    def decorator(f):
        return _authorize_api_token(f, required_permission)

    return decorator


def _authorize_api_token(f, required_permission: str):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        from web.models.user import APIToken, User

        auth_header = request.headers.get("Authorization", "")

        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Authorization header."}), 401

        raw_token = auth_header[7:]  # Strip "Bearer "

        if not raw_token or len(raw_token.encode("utf-8")) > 72:
            return jsonify({"error": "API token is required."}), 401

        # Use fingerprint for fast pre-filtering (constant time per candidate)
        fingerprint = _compute_token_fingerprint(raw_token)

        # First try fingerprint-based lookup (fast path)
        candidates = APIToken.query.filter_by(token_fingerprint=fingerprint).all()

        matched_token = None
        for token_record in candidates:
            if bcrypt.check_password_hash(token_record.token_hash, raw_token):
                matched_token = token_record
                break

        # Older tokens may not yet have a fingerprint.
        if matched_token is None:
            legacy_tokens = APIToken.query.filter(APIToken.token_fingerprint.is_(None)).all()
            for token_record in legacy_tokens:
                if bcrypt.check_password_hash(token_record.token_hash, raw_token):
                    matched_token = token_record
                    # Backfill fingerprint for future fast lookups
                    token_record.token_fingerprint = fingerprint
                    db.session.commit()
                    break

        if matched_token is None:
            return jsonify({"error": "Invalid or expired token."}), 401

        # Check expiry
        if matched_token.expires_at and matched_token.expires_at < datetime.utcnow():
            return jsonify({"error": "Invalid or expired token."}), 401

        user = User.query.get(matched_token.user_id)
        if user is None or not user.is_active:
            return jsonify({"error": "Invalid or expired token."}), 401

        from web.models.project import ProjectMembership
        from web.projects.access import PROJECT_ROLES

        membership = ProjectMembership.query.filter_by(
            user_id=user.id, project_id=matched_token.project_id,
        ).first() if matched_token.project_id else None
        if membership is None:
            return jsonify({"error": "Invalid or revoked project token."}), 401
        required_level = TOKEN_PERMISSIONS[required_permission]
        if (TOKEN_PERMISSIONS.get(matched_token.permissions, 0) < required_level
                or ROLE_HIERARCHY.get(user.role, 0) < required_level
                or PROJECT_ROLES.get(membership.role, 0) < required_level):
            return jsonify({"error": "Insufficient token permissions or owner role."}), 403

        matched_token.last_used_at = datetime.utcnow()
        db.session.commit()

        g.api_token = matched_token
        g.api_user = user
        g.api_project_id = membership.project_id

        return f(*args, **kwargs)
    return decorated_function

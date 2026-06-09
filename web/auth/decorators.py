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
    "analyst": 2,
    "viewer": 1,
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


def api_token_required(f):
    """Decorator that authenticates requests using a Bearer API token.

    Looks for the token in the Authorization header: `Bearer <token>`.
    Sets `g.api_token` and `g.api_user` on success.
    Returns 401 JSON response if token is missing or invalid.

    Uses SHA-256 fingerprint for fast pre-filtering to avoid timing attacks
    from iterating all tokens with bcrypt.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        from web.models.user import APIToken, User

        auth_header = request.headers.get("Authorization", "")

        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Authorization header."}), 401

        raw_token = auth_header[7:]  # Strip "Bearer "

        if not raw_token or len(raw_token) > 256:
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

        # Fallback: check all tokens if no fingerprint match (backward compat)
        if matched_token is None and not candidates:
            all_tokens = APIToken.query.all()
            for token_record in all_tokens:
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

        # Update last_used_at
        matched_token.last_used_at = datetime.utcnow()
        db.session.commit()

        # Load associated user
        user = User.query.get(matched_token.user_id)
        if user is None:
            return jsonify({"error": "Token owner not found."}), 401

        g.api_token = matched_token
        g.api_user = user

        return f(*args, **kwargs)
    return decorated_function

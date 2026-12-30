"""JWT browser sessions and their server-side revocation registry."""

import hashlib
import hmac
import secrets
import time

import jwt
from flask import current_app
from redis import Redis

SESSION_LIFETIME = 15 * 60
JWT_COOKIE = "vulnthree_session"
SESSION_MARKER_COOKIE = "vulnthree_session_started"
JWT_ISSUER = "vulnthree-web"
JWT_AUDIENCE = "vulnthree-browser"


def browser_cookie_name(name: str) -> str:
    return "__Host-" + name if current_app.config["SESSION_COOKIE_SECURE"] else name


def _jwt_key() -> bytes:
    secret = current_app.config["SECRET_KEY"].encode("utf-8")
    return hmac.new(secret, b"vulnthree:browser-jwt:v1", hashlib.sha256).digest()


def issue_browser_token(user_id: int, session_id: str, security_version: int) -> tuple[str, int]:
    issued_at = int(time.time())
    expires_at = issued_at + SESSION_LIFETIME
    token = jwt.encode({
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "sub": str(user_id),
        "jti": session_id,
        "ver": security_version,
        "iat": issued_at,
        "exp": expires_at,
    }, _jwt_key(), algorithm="HS256")
    return token, expires_at


def validate_browser_token(token: str) -> dict | None:
    try:
        claims = jwt.decode(
            token, _jwt_key(), algorithms=["HS256"], issuer=JWT_ISSUER,
            audience=JWT_AUDIENCE,
            options={"require": ["iss", "aud", "sub", "jti", "ver", "iat", "exp"]},
        )
    except jwt.InvalidTokenError:
        return None
    if (not isinstance(claims["sub"], str) or not claims["sub"].isdigit()
            or not isinstance(claims["jti"], str) or not claims["jti"]
            or type(claims["ver"]) is not int
            or type(claims["iat"]) is not int or type(claims["exp"]) is not int
            or claims["exp"] - claims["iat"] != SESSION_LIFETIME):
        return None
    return claims


class BrowserSessionStore:
    def __init__(self, redis_url: str):
        self.redis = Redis.from_url(
            redis_url, decode_responses=True, socket_connect_timeout=2, socket_timeout=2,
        )

    @staticmethod
    def _key(session_id: str) -> str:
        return "vulnthree:browser-session:" + session_id

    def create(self, user_id: int, lifetime: int) -> str:
        session_id = secrets.token_urlsafe(32)
        if not self.redis.set(self._key(session_id), str(user_id), ex=lifetime, nx=True):
            raise RuntimeError("Could not create browser session.")
        return session_id

    def is_active(self, session_id: str, user_id: str) -> bool:
        return self.redis.get(self._key(session_id)) == user_id

    def revoke(self, session_id: str) -> None:
        self.redis.delete(self._key(session_id))

"""Server-side registry for revocable browser sessions."""

import secrets

from redis import Redis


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

    def is_active(self, session_id: str, user_id: str, lifetime: int) -> bool:
        return self.redis.getex(self._key(session_id), ex=lifetime) == user_id

    def revoke(self, session_id: str) -> None:
        self.redis.delete(self._key(session_id))

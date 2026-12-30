import os
import time

import pytest

from web.auth.sessions import BrowserSessionStore


@pytest.mark.external
def test_redis_session_refresh_expiration_and_revocation():
    url = os.environ.get("VULNTHREE_TEST_REDIS_URL")
    if not url:
        pytest.skip("VULNTHREE_TEST_REDIS_URL must point to an isolated test Redis")

    store = BrowserSessionStore(url)
    first = store.create(1, 15)
    second = store.create(1, 15)
    try:
        first_key = store._key(first)
        store.redis.expire(first_key, 2)
        assert store.is_active(first, "1", 15)
        assert store.redis.ttl(first_key) >= 13
        store.revoke(first)
        assert not store.is_active(first, "1", 15)
        assert store.is_active(second, "1", 15)
        store.redis.expire(store._key(second), 1)
        time.sleep(1.2)
        assert not store.is_active(second, "1", 15)
    finally:
        store.revoke(first)
        store.revoke(second)

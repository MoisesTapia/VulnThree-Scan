"""Short-lived, bounded cache for vulnerability provider responses."""

import json
import os
import sqlite3
import threading
import time


class SimpleCache:
    """Cache successful responses in memory or a transactional SQLite file."""

    def __init__(self, name, max_size=1000, persist=True, ttl_seconds=86400):
        if max_size < 1 or ttl_seconds <= 0:
            raise ValueError("Cache size and TTL must be positive.")
        self.name = name
        self.max_size = max_size
        self.persist = persist
        self.ttl_seconds = ttl_seconds
        self.cache = {}
        self._lock = threading.RLock()

    def _get_cache_file_path(self):
        cache_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), ".cache")
        os.makedirs(cache_dir, exist_ok=True)
        return os.path.join(cache_dir, f"{self.name}_cache.sqlite3")

    def _connect(self):
        connection = sqlite3.connect(self._get_cache_file_path(), timeout=10)
        connection.execute(
            "CREATE TABLE IF NOT EXISTS entries ("
            "key TEXT PRIMARY KEY, value TEXT NOT NULL, expires REAL NOT NULL, "
            "accessed REAL NOT NULL, access_count INTEGER NOT NULL)"
        )
        return connection

    def get(self, key):
        now = time.time()
        if not self.persist:
            with self._lock:
                entry = self.cache.get(key)
                if entry is None:
                    return None
                if entry["expires"] <= now:
                    del self.cache[key]
                    return None
                entry["accessed"] = now
                entry["access_count"] += 1
                return entry["value"]
        connection = self._connect()
        try:
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    "SELECT value, expires FROM entries WHERE key = ?", (key,)
                ).fetchone()
                if row is None:
                    return None
                if row[1] <= now:
                    connection.execute("DELETE FROM entries WHERE key = ?", (key,))
                    return None
                connection.execute(
                    "UPDATE entries SET accessed = ?, access_count = access_count + 1 WHERE key = ?",
                    (now, key),
                )
                return json.loads(row[0])
        finally:
            connection.close()

    def set(self, key, value):
        if isinstance(value, dict) and (
            "error" in value or value.get("coverage_status") in ("partial", "failed", "skipped")
        ):
            return
        now = time.time()
        if not self.persist:
            with self._lock:
                self.cache[key] = {
                    "value": value, "expires": now + self.ttl_seconds,
                    "accessed": now, "access_count": 0,
                }
                while len(self.cache) > self.max_size:
                    oldest = min(self.cache, key=lambda item: self.cache[item]["accessed"])
                    del self.cache[oldest]
            return
        encoded = json.dumps(value)
        connection = self._connect()
        try:
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute("DELETE FROM entries WHERE expires <= ?", (now,))
                connection.execute(
                    "INSERT INTO entries VALUES (?, ?, ?, ?, 0) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value, expires = excluded.expires, "
                    "accessed = excluded.accessed, access_count = 0",
                    (key, encoded, now + self.ttl_seconds, now),
                )
                connection.execute(
                    "DELETE FROM entries WHERE key IN "
                    "(SELECT key FROM entries ORDER BY accessed DESC, key DESC LIMIT -1 OFFSET ?)",
                    (self.max_size,),
                )
        finally:
            connection.close()

    def clear(self):
        if not self.persist:
            with self._lock:
                self.cache.clear()
            return
        connection = self._connect()
        try:
            with connection:
                connection.execute("DELETE FROM entries")
        finally:
            connection.close()

    def stats(self):
        now = time.time()
        if not self.persist:
            with self._lock:
                entries = [item for item in self.cache.values() if item["expires"] > now]
                size = len(entries)
                access_count = sum(item["access_count"] for item in entries)
        else:
            connection = self._connect()
            try:
                size, access_count = connection.execute(
                    "SELECT COUNT(*), COALESCE(SUM(access_count), 0) FROM entries WHERE expires > ?",
                    (now,),
                ).fetchone()
            finally:
                connection.close()
        return {"size": size, "max_size": self.max_size, "hit_rate": 0.0, "access_count": access_count}

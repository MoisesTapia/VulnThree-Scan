"""Cooperative provider rate limits shared by local scanner processes."""

import os
import sqlite3
import time

import requests


INTERVALS = {"nvd": 6.1, "snyk": 0.5}


def _database_path():
    directory = os.path.join(os.path.dirname(os.path.dirname(__file__)), ".cache")
    os.makedirs(directory, exist_ok=True)
    return os.path.join(directory, "provider_rate.sqlite3")


def reserve(provider):
    """Reserve a bounded local request slot, or report saturation."""
    interval = INTERVALS[provider]
    connection = sqlite3.connect(_database_path(), timeout=10)
    try:
        connection.execute("CREATE TABLE IF NOT EXISTS slots (provider TEXT PRIMARY KEY, next_time REAL NOT NULL)")
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            now = time.time()
            row = connection.execute("SELECT next_time FROM slots WHERE provider = ?", (provider,)).fetchone()
            scheduled = max(now, row[0] if row else now)
            delay = scheduled - now
            if delay > 30:
                raise requests.RequestException(f"Local {provider} rate limit is saturated.")
            connection.execute(
                "INSERT INTO slots VALUES (?, ?) ON CONFLICT(provider) DO UPDATE SET next_time=excluded.next_time",
                (provider, scheduled + interval),
            )
    finally:
        connection.close()
    if delay:
        time.sleep(delay)

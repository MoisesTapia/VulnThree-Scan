import os
import subprocess
import sys

import pytest

from web.config import _database_uri


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("postgresql://user:pass@db/test", "postgresql+psycopg2://user:pass@db/test"),
        ("postgresql+psycopg2://user:pass@db/test", "postgresql+psycopg2://user:pass@db/test"),
        ("postgresql+psycopg://user:pass@db/test", "postgresql+psycopg://user:pass@db/test"),
        ("sqlite:///:memory:", "sqlite:///:memory:"),
    ],
)
def test_database_uri_selects_installed_driver_without_overriding_explicit_choice(value, expected):
    assert _database_uri(value) == expected


@pytest.mark.parametrize("secret", [
    "", "short", " " * 32, "change-this-to-a-random-64-char-hex-string",
    "  CHANGE-ME-IN-PRODUCTION-DO-NOT-USE  ",
])
def test_production_rejects_missing_short_or_default_secret(monkeypatch, secret):
    from web import create_app
    from web.config import ProductionConfig

    monkeypatch.setattr(ProductionConfig, "SECRET_KEY", secret)
    with pytest.raises(RuntimeError, match="Production SECRET_KEY"):
        create_app("production")


@pytest.mark.parametrize("lifetime", [0, -3600])
def test_production_rejects_nonpositive_session_lifetime(monkeypatch, lifetime):
    from web import create_app
    from web.config import ProductionConfig

    monkeypatch.setattr(ProductionConfig, "SECRET_KEY", "a" * 32)
    monkeypatch.setattr(ProductionConfig, "PERMANENT_SESSION_LIFETIME", lifetime)
    with pytest.raises(RuntimeError, match="SESSION_LIFETIME_HOURS"):
        create_app("production")


@pytest.mark.parametrize("lifetime", ["0", "-1", "invalid"])
def test_production_environment_rejects_invalid_session_lifetime(lifetime):
    env = os.environ.copy()
    env.update({
        "FLASK_ENV": "production",
        "SECRET_KEY": "a" * 32,
        "SESSION_LIFETIME_HOURS": lifetime,
        "DATABASE_URL": "sqlite://",
        "REDIS_URL": "memory://",
    })
    result = subprocess.run(
        [sys.executable, "-c", "from web import create_app; create_app()"],
        env=env, capture_output=True, text=True,
    )
    assert result.returncode != 0
    assert "SESSION_LIFETIME_HOURS" in result.stderr

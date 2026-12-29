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


@pytest.mark.parametrize("secret", ["", "short", "change-this-to-a-random-64-char-hex-string"])
def test_production_rejects_missing_short_or_default_secret(monkeypatch, secret):
    from web import create_app
    from web.config import ProductionConfig

    monkeypatch.setattr(ProductionConfig, "SECRET_KEY", secret)
    with pytest.raises(RuntimeError, match="Production SECRET_KEY"):
        create_app("production")

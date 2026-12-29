"""Configuration classes for the VulnThree web portal."""

import os


def _database_uri(value: str) -> str:
    """Use the installed psycopg2 driver for PostgreSQL URLs without a driver."""
    if value.startswith("postgresql://"):
        return "postgresql+psycopg2://" + value[len("postgresql://"):]
    return value


class Config:
    """Base configuration."""

    SECRET_KEY = os.environ.get("SECRET_KEY", "change-me-in-production")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # PostgreSQL
    SQLALCHEMY_DATABASE_URI = _database_uri(
        os.environ.get(
            "DATABASE_URL",
            "postgresql://vulnthree:vulnthree@localhost:5432/vulnthree",
        )
    )

    # Redis
    REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
    AWS_INSPECTOR_ACCOUNT_ID = os.environ.get("AWS_INSPECTOR_ACCOUNT_ID", "")
    AWS_REGION = os.environ.get("AWS_REGION", "")
    SCAN_ASYNC_WEB_ENABLED = os.environ.get("SCAN_ASYNC_WEB_ENABLED", "false").lower() == "true"

    # Session
    SESSION_TYPE = "filesystem"
    PERMANENT_SESSION_LIFETIME = int(
        os.environ.get("SESSION_LIFETIME_HOURS", "8")
    ) * 3600

    # Rate limiting
    RATELIMIT_STORAGE_URI = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
    RATELIMIT_DEFAULT = "200/hour"

    # Session cookie security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    # AI provider
    AI_EXTERNAL_ANALYSIS_ENABLED = os.environ.get("AI_EXTERNAL_ANALYSIS_ENABLED", "false").lower() == "true"
    AI_PROVIDER = os.environ.get("AI_PROVIDER")  # openai | gemini | claude
    OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY")
    GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY")
    ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY")


class DevelopmentConfig(Config):
    """Development configuration."""

    DEBUG = True
    SQLALCHEMY_ECHO = True


class ProductionConfig(Config):
    """Production configuration."""

    DEBUG = False
    SQLALCHEMY_ECHO = False
    PROPAGATE_EXCEPTIONS = False
    TRAP_HTTP_EXCEPTIONS = False

    # Production secret is checked when the app is created.
    SECRET_KEY = os.environ.get("SECRET_KEY", "")

    # Session security
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    # Proxy settings (for running behind reverse proxy)
    PREFERRED_URL_SCHEME = "https"


class TestingConfig(Config):
    """Testing configuration."""

    TESTING = True
    SQLALCHEMY_DATABASE_URI = _database_uri(
        os.environ.get(
            "TEST_DATABASE_URL",
            "postgresql://vulnthree:vulnthree@localhost:5432/vulnthree_test",
        )
    )
    WTF_CSRF_ENABLED = False


config_by_name = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}

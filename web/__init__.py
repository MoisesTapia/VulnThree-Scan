"""VulnThree Web Portal — Flask application factory."""

import os

from flask import Flask, session

from web.config import config_by_name
from web.extensions import db, migrate, login_manager, limiter, bcrypt, csrf


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the Flask application.

    Args:
        config_name: One of 'development', 'production', 'testing'.
                     Defaults to FLASK_ENV env var or 'development'.
    """
    if config_name is None:
        config_name = os.environ.get("FLASK_ENV", "development")

    app = Flask(
        __name__,
        static_folder="static",
        template_folder="templates",
    )
    app.config.from_object(config_by_name[config_name])

    if config_name == "production":
        secret = app.config.get("SECRET_KEY")
        if (not isinstance(secret, str) or len(secret.encode("utf-8")) < 32
                or not secret.strip()
                or secret.strip().lower().startswith(("change-me", "change-this"))):
            raise RuntimeError("Production SECRET_KEY must be a non-default value of at least 32 bytes.")
        if app.permanent_session_lifetime.total_seconds() <= 0:
            raise RuntimeError("SESSION_LIFETIME_HOURS must be greater than zero.")

    # Initialize extensions
    db.init_app(app)
    migrate.init_app(app, db)
    login_manager.init_app(app)
    limiter.init_app(app)
    bcrypt.init_app(app)
    csrf.init_app(app)

    from web.auth.sessions import BrowserSessionStore
    app.extensions["browser_session_store"] = BrowserSessionStore(app.config["REDIS_URL"])

    # Security middleware (OWASP A06:2025)
    from web.security import register_security_headers, register_request_limits, register_error_handlers
    register_security_headers(app)
    register_request_limits(app)
    register_error_handlers(app)

    # Import models so Alembic can detect them
    with app.app_context():
        import web.models  # noqa: F401

    # User loader for Flask-Login
    @login_manager.user_loader
    def load_user(user_id):
        from web.models.user import User

        session_id = session.get("_browser_session_id")
        if not isinstance(session_id, str) or not session_id:
            return None
        store = app.extensions["browser_session_store"]
        lifetime = int(app.permanent_session_lifetime.total_seconds())
        if not store.is_active(session_id, user_id, lifetime):
            return None
        return User.query.get(int(user_id))

    # Register blueprints
    _register_blueprints(app)

    # Register Swagger UI (requires login)
    _register_swagger(app)

    # Register CLI commands
    _register_cli(app)

    # Root redirect to dashboard
    @app.route("/")
    def root():
        from flask import redirect, url_for
        return redirect(url_for("dashboard.index"))

    return app


def _register_cli(app: Flask) -> None:
    """Register custom CLI commands."""
    import click
    import json
    import logging
    import re
    from pathlib import Path

    from web.auth.routes import validate_password

    known_default_passwords = ("Admin123!@#secure", "ChangeMe!Str0ng#Pass")

    def check_admin_password(password: str) -> None:
        if password in known_default_passwords:
            raise click.ClickException("The password is a known default and must not be used.")
        errors = validate_password(password)
        if len(password.encode("utf-8")) > 72:
            errors.append("Password must not exceed 72 UTF-8 bytes.")
        if errors:
            raise click.ClickException(" ".join(errors))

    @app.cli.command("seed-admin")
    def seed_admin():
        """Create the initial admin if no admin exists."""
        from web.models.user import User

        admins = User.query.filter_by(role="admin").all()
        if admins:
            for admin in admins:
                if any(admin.check_password(password) for password in known_default_passwords):
                    raise click.ClickException(
                        f"Admin user '{admin.username}' has a known default password. "
                        "Rotate it with reset-admin-password before starting."
                    )
            click.echo("An admin user already exists; skipping bootstrap.")
            return

        username = os.environ.get("ADMIN_USERNAME", "").strip()
        password = os.environ.get("ADMIN_PASSWORD", "")
        email = os.environ.get("ADMIN_EMAIL", "").strip() or None
        if not username or not password:
            raise click.ClickException(
                "ADMIN_USERNAME and ADMIN_PASSWORD are required to create the initial admin."
            )
        if len(username) > 80 or not re.fullmatch(r"[a-zA-Z0-9_.-]+", username):
            raise click.ClickException("ADMIN_USERNAME must use 1-80 letters, numbers, dots, underscores or hyphens.")
        check_admin_password(password)
        if User.query.filter_by(username=username).first():
            raise click.ClickException("ADMIN_USERNAME is already in use by a non-admin user.")

        user = User(username=username, email=email, role="admin")
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        click.echo(f"Admin user '{username}' created successfully.")

    @app.cli.command("reset-admin-password")
    @click.option("--username", required=True, help="Admin username.")
    def reset_admin_password(username: str):
        """Rotate an existing admin password using an interactive prompt."""
        from web.models.user import User

        user = User.query.filter_by(username=username, role="admin").first()
        if user is None:
            raise click.ClickException("Admin user not found.")
        password = click.prompt("New password", hide_input=True, confirmation_prompt=True)
        check_admin_password(password)
        user.set_password(password)
        db.session.commit()
        click.echo("Admin password updated successfully.")

    @app.cli.command("inventory-legacy-reports")
    @click.option(
        "--root", required=True,
        type=click.Path(exists=True, file_okay=False, readable=True, path_type=Path),
        help="Directory to inspect on this instance; no files are removed.",
    )
    def inventory_legacy_reports(root: Path):
        """List legacy report metadata and whether paths exist under ROOT."""
        from web.reports.inventory import legacy_report_inventory

        errors = False
        engine = db.engine
        previous_echo = engine.echo
        engine.echo = False
        logger = engine.logger
        previous_level = logger.level
        logger.setLevel(logging.WARNING)
        try:
            for item in legacy_report_inventory(root):
                click.echo(json.dumps(item, ensure_ascii=True))
                errors = errors or item["status"] == "error"
        finally:
            db.session.remove()
            logger.setLevel(previous_level)
            engine.echo = previous_echo
        if errors:
            raise click.ClickException("Some report paths could not be inspected.")


def _register_blueprints(app: Flask) -> None:
    """Register all application blueprints."""
    from web.auth import auth_bp
    from web.dashboard import dashboard_bp
    from web.scans import scans_bp
    from web.reports import reports_bp
    from web.ai import ai_bp
    from web.api import api_bp
    from web.admin import admin_bp
    from web.inspector import inspector_bp

    csrf.exempt(api_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(inspector_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(scans_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(ai_bp)
    app.register_blueprint(api_bp, url_prefix="/api/v1")
    app.register_blueprint(admin_bp)


def _register_swagger(app: Flask) -> None:
    """Register Swagger UI with login-required access."""
    from flask_swagger_ui import get_swaggerui_blueprint
    from flask_login import login_required
    from flask import send_from_directory

    SWAGGER_URL = "/api/docs"
    API_SPEC_URL = "/api/spec"

    swagger_bp = get_swaggerui_blueprint(
        SWAGGER_URL,
        API_SPEC_URL,
        config={"app_name": "VulnThree API", "docExpansion": "list"},
    )

    # Protect the swagger UI with login
    @swagger_bp.before_request
    @login_required
    def _require_login():
        pass

    app.register_blueprint(swagger_bp, url_prefix=SWAGGER_URL)

    # Serve the spec through a protected route (not /static/)
    @app.route("/api/spec")
    @login_required
    def api_spec():
        return send_from_directory(app.static_folder, "swagger.json")

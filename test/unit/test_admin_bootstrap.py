import os
import json
import logging
import subprocess
import sys
from pathlib import Path

import pytest
from flask import Flask

from web import _register_cli, create_app
from web.config import TestingConfig
from web.extensions import bcrypt, db
from web.models.user import User
from web.models.report import Report
from web.models.scan import Scan


@pytest.fixture
def app(monkeypatch):
    for name in ("ADMIN_USERNAME", "ADMIN_PASSWORD", "ADMIN_EMAIL"):
        monkeypatch.delenv(name, raising=False)

    app = Flask(__name__)
    app.config.update(
        TESTING=True,
        SQLALCHEMY_DATABASE_URI="sqlite://",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
    )
    db.init_app(app)
    bcrypt.init_app(app)
    _register_cli(app)
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


def test_seed_requires_explicit_credentials(app, monkeypatch):
    runner = app.test_cli_runner()
    assert runner.invoke(args=["seed-admin"]).exit_code != 0
    monkeypatch.setenv("ADMIN_USERNAME", "bootstrap-owner")
    assert runner.invoke(args=["seed-admin"]).exit_code != 0
    assert User.query.count() == 0


@pytest.mark.parametrize("password", ["Admin123!@#secure", "ChangeMe!Str0ng#Pass", "short"])
def test_seed_rejects_known_or_weak_password(app, monkeypatch, password):
    monkeypatch.setenv("ADMIN_USERNAME", "bootstrap-owner")
    monkeypatch.setenv("ADMIN_PASSWORD", password)
    result = app.test_cli_runner().invoke(args=["seed-admin"])
    assert result.exit_code != 0
    assert User.query.count() == 0


def test_seed_creates_once_and_restart_does_not_change_password(app, monkeypatch):
    monkeypatch.setenv("ADMIN_USERNAME", "bootstrap-owner")
    monkeypatch.setenv("ADMIN_PASSWORD", "Unique!ExamplePassword2026")
    runner = app.test_cli_runner()
    assert runner.invoke(args=["seed-admin"]).exit_code == 0
    user = User.query.one()
    assert user.role == "admin"
    assert user.check_password("Unique!ExamplePassword2026")

    monkeypatch.delenv("ADMIN_USERNAME")
    monkeypatch.delenv("ADMIN_PASSWORD")
    assert runner.invoke(args=["seed-admin"]).exit_code == 0
    assert User.query.count() == 1
    assert User.query.one().check_password("Unique!ExamplePassword2026")


def test_existing_default_password_blocks_seed_until_rotated(app):
    user = User(username="admin", role="admin")
    user.set_password("Admin123!@#secure")
    db.session.add(user)
    db.session.commit()
    runner = app.test_cli_runner()

    assert runner.invoke(args=["seed-admin"]).exit_code != 0
    reset = runner.invoke(
        args=["reset-admin-password", "--username", "admin"],
        input="New!ExamplePassword2026\nNew!ExamplePassword2026\n",
    )
    assert reset.exit_code == 0, reset.output
    assert "New!ExamplePassword2026" not in reset.output
    assert runner.invoke(args=["seed-admin"]).exit_code == 0
    assert User.query.one().check_password("New!ExamplePassword2026")


def test_reset_rejects_default_password_and_unknown_user(app):
    user = User(username="admin", role="admin")
    user.set_password("Unique!ExamplePassword2026")
    db.session.add(user)
    db.session.commit()
    runner = app.test_cli_runner()
    invalid = runner.invoke(
        args=["reset-admin-password", "--username", "admin"],
        input="Admin123!@#secure\nAdmin123!@#secure\n",
    )
    assert invalid.exit_code != 0
    missing = runner.invoke(args=["reset-admin-password", "--username", "missing"])
    assert missing.exit_code != 0
    assert user.check_password("Unique!ExamplePassword2026")


def test_seed_does_not_promote_existing_user(app, monkeypatch):
    user = User(username="existing", role="viewer")
    user.set_password("Unique!ExamplePassword2026")
    db.session.add(user)
    db.session.commit()
    monkeypatch.setenv("ADMIN_USERNAME", "existing")
    monkeypatch.setenv("ADMIN_PASSWORD", "Another!ExamplePassword2026")
    result = app.test_cli_runner().invoke(args=["seed-admin"])
    assert result.exit_code != 0
    assert User.query.one().role == "viewer"


def test_factory_registers_commands(monkeypatch):
    monkeypatch.setattr(TestingConfig, "SQLALCHEMY_DATABASE_URI", "sqlite://")
    monkeypatch.setattr(TestingConfig, "RATELIMIT_STORAGE_URI", "memory://")
    app = create_app("testing")
    assert "seed-admin" in app.cli.commands
    assert "reset-admin-password" in app.cli.commands
    assert "inventory-legacy-reports" in app.cli.commands
    assert app.test_client().get("/").status_code == 302


def test_legacy_report_inventory_is_read_only_and_confined_to_root(app, tmp_path):
    root = tmp_path / "reports"
    root.mkdir()
    existing = root / "existing.json"
    existing.write_text("test data")
    outside = tmp_path / "outside.json"
    outside.write_text("outside")
    (root / "link.json").symlink_to(outside)
    scan = Scan(scan_type="single", packages_input="example==1")
    db.session.add(scan)
    db.session.flush()
    for path in (existing, root / "missing.json", outside, root / "link.json", root):
        db.session.add(Report(scan_id=scan.id, format="json", file_path=str(path)))
    db.session.add(Report(scan_id=scan.id, format="json", file_path=None))
    db.session.commit()

    result = app.test_cli_runner().invoke(args=["inventory-legacy-reports", "--root", str(root)])
    assert result.exit_code == 0, result.output
    items = [json.loads(line) for line in result.output.splitlines()]
    assert [item["status"] for item in items] == [
        "present", "missing", "outside_root", "outside_root", "not_regular_file",
    ]
    assert existing.read_text() == "test data"
    assert outside.read_text() == "outside"
    assert Report.query.count() == 6


def test_legacy_inventory_reports_inspection_errors(app, tmp_path):
    scan = Scan(scan_type="single", packages_input="example==1")
    db.session.add(scan)
    db.session.flush()
    db.session.add(Report(scan_id=scan.id, format="json", file_path="invalid\0path"))
    db.session.commit()
    result = app.test_cli_runner().invoke(args=["inventory-legacy-reports", "--root", str(tmp_path)])
    assert result.exit_code != 0
    assert json.loads(result.output.splitlines()[0])["status"] == "error"
    assert "could not be inspected" in result.output


def test_legacy_inventory_does_not_emit_sql_in_development(app, tmp_path, caplog):
    engine = db.engine
    old_echo = engine.echo
    engine.echo = True
    try:
        with caplog.at_level(logging.INFO, logger="sqlalchemy.engine.Engine"):
            result = app.test_cli_runner().invoke(args=["inventory-legacy-reports", "--root", str(tmp_path)])
            assert engine.echo is True
            assert logging.getLogger("sqlalchemy.engine.Engine").level == logging.INFO
        assert result.exit_code == 0, result.output
        assert not any("SELECT" in record.getMessage() and "reports" in record.getMessage()
                       for record in caplog.records)
    finally:
        engine.echo = old_echo


def test_legacy_web_entrypoint_is_disabled():
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [sys.executable, str(root / "web" / "app.py")],
        capture_output=True,
        text=True,
        cwd=root,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert result.returncode != 0
    assert "legacy" in result.stderr.lower()
    assert "web:create_app()" in result.stderr

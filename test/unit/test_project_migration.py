import importlib

from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, text


def test_project_migration_preserves_legacy_scans_and_revokes_old_keys():
    migration = importlib.import_module("migrations.versions.f8a9b0c1d2e3_add_projects")
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE users (id INTEGER PRIMARY KEY, role VARCHAR(20))"))
        connection.execute(text("CREATE TABLE scans (id INTEGER PRIMARY KEY, user_id INTEGER)"))
        connection.execute(text("CREATE TABLE api_tokens (id INTEGER PRIMARY KEY, user_id INTEGER)"))
        connection.execute(text("CREATE TABLE inspector_syncs (id INTEGER PRIMARY KEY)"))
        connection.execute(text("INSERT INTO users VALUES (1, 'viewer'), (2, 'admin')"))
        connection.execute(text("INSERT INTO scans VALUES (1, 1)"))
        connection.execute(text("INSERT INTO api_tokens VALUES (1, 1)"))
        with Operations.context(MigrationContext.configure(connection)):
            migration.upgrade()
        assert connection.execute(text("SELECT role FROM users WHERE id=1")).scalar_one() == "workspace_owner"
        assert connection.execute(text("SELECT role FROM users WHERE id=2")).scalar_one() == "admin"
        assert connection.execute(text("SELECT COUNT(*) FROM api_tokens")).scalar_one() == 0
        assert connection.execute(text("SELECT user_id, project_id FROM scans")).one() == (1, None)


def test_sbom_migration_preserves_existing_scans():
    migration = importlib.import_module("migrations.versions.0a1b2c3d4e5f_add_sbom_inventories")
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE users (id INTEGER PRIMARY KEY)"))
        connection.execute(text("CREATE TABLE projects (id VARCHAR(36) PRIMARY KEY)"))
        connection.execute(text("CREATE TABLE scans (id INTEGER PRIMARY KEY)"))
        connection.execute(text("INSERT INTO scans VALUES (1)"))
        with Operations.context(MigrationContext.configure(connection)):
            migration.upgrade()
            assert connection.execute(text("SELECT sbom_id FROM scans WHERE id=1")).scalar_one() is None
            migration.downgrade()
        assert connection.execute(text("SELECT COUNT(*) FROM scans")).scalar_one() == 1


def test_user_administration_migration_preserves_existing_users():
    migration = importlib.import_module("migrations.versions.1b2c3d4e5f6a_user_administration")
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(80))"))
        connection.execute(text("INSERT INTO users VALUES (1, 'existing')"))
        with Operations.context(MigrationContext.configure(connection)):
            migration.upgrade()
            row = connection.execute(text("SELECT username, disabled, security_version FROM users")).one()
            assert row == ("existing", 0, 0)
            migration.downgrade()
        assert connection.execute(text("SELECT username FROM users")).scalar_one() == "existing"


def test_user_deletion_migration_preserves_existing_users():
    migration = importlib.import_module("migrations.versions.2c3d4e5f6a7b_user_deletion")
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(80))"))
        connection.execute(text("INSERT INTO users VALUES (1, 'existing')"))
        with Operations.context(MigrationContext.configure(connection)):
            migration.upgrade()
            assert connection.execute(text("SELECT username, deleted_at FROM users")).one() == ("existing", None)
            migration.downgrade()
        assert connection.execute(text("SELECT username FROM users")).scalar_one() == "existing"


def test_project_context_migration_preserves_existing_project():
    migration = importlib.import_module("migrations.versions.3d4e5f6a7b8c_project_context")
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE projects (id VARCHAR(36) PRIMARY KEY, name TEXT)"))
        connection.execute(text("INSERT INTO projects VALUES ('project-1', 'Existing')"))
        with Operations.context(MigrationContext.configure(connection)):
            migration.upgrade()
            assert connection.execute(text(
                "SELECT name, description, criticality FROM projects"
            )).one() == ("Existing", None, None)
            migration.downgrade()
        assert connection.execute(text("SELECT name FROM projects")).scalar_one() == "Existing"


def test_tracking_migration_preserves_existing_project_and_scans():
    migration = importlib.import_module("migrations.versions.4e5f6a7b8c9d_tracked_findings")
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.execute(text("PRAGMA foreign_keys=ON"))
        connection.execute(text("CREATE TABLE users (id INTEGER PRIMARY KEY)"))
        connection.execute(text("CREATE TABLE projects (id VARCHAR(36) PRIMARY KEY, name TEXT)"))
        connection.execute(text("CREATE TABLE scans (id INTEGER PRIMARY KEY, project_id VARCHAR(36) REFERENCES projects(id))"))
        connection.execute(text("INSERT INTO projects VALUES ('project-1', 'Existing')"))
        connection.execute(text("INSERT INTO scans VALUES (1, 'project-1')"))
        with Operations.context(MigrationContext.configure(connection)):
            migration.upgrade()
            assert connection.execute(text(
                "SELECT name, monitoring_interval_hours FROM projects"
            )).one() == ("Existing", None)
            migration.downgrade()
        assert connection.execute(text("SELECT name FROM projects")).scalar_one() == "Existing"
        assert connection.execute(text("SELECT COUNT(*) FROM scans")).scalar_one() == 1

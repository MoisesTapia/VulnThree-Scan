import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest


@pytest.mark.external
def test_compose_propagates_environment_configuration(tmp_path):
    root = Path(__file__).resolve().parents[2]
    shutil.copy(root / "docker-compose.yml", tmp_path / "docker-compose.yml")
    (tmp_path / ".env").write_text("SECRET_KEY=placeholder-test-only\n")
    env = {
        **os.environ,
        "SECRET_KEY": "injected-test-only",
        "OPENAI_API_KEY": "injected-ai-test-only",
        "NVD_API_KEY": "injected-nvd-test-only",
        "FORWARDED_ALLOW_IPS": "192.0.2.1",
        "POSTGRES_PASSWORD": "unique-password-test-only",
    }
    result = subprocess.run(
        ["docker", "compose", "--profile", "scans", "--profile", "aws", "config", "--format", "json"],
        cwd=tmp_path, env=env, capture_output=True, text=True, check=True,
    )
    services = json.loads(result.stdout)["services"]
    assert all(services[name]["environment"]["SECRET_KEY"] == "injected-test-only"
               for name in ("web", "scan-worker", "aws-worker"))
    assert services["web"]["environment"]["OPENAI_API_KEY"] == "injected-ai-test-only"
    assert services["web"]["environment"]["FORWARDED_ALLOW_IPS"] == "192.0.2.1"
    assert services["scan-worker"]["environment"]["NVD_API_KEY"] == "injected-nvd-test-only"
    assert services["db"]["environment"]["POSTGRES_PASSWORD"] == "unique-password-test-only"
    assert all(services[name]["environment"]["DATABASE_URL"]
               == "postgresql://vulnthree:unique-password-test-only@db:5432/vulnthree"
               for name in ("web", "scan-worker", "aws-worker"))


@pytest.mark.external
@pytest.mark.parametrize("setting", ["", "POSTGRES_PASSWORD=\n"])
def test_compose_requires_a_nonempty_postgres_password(tmp_path, setting):
    root = Path(__file__).resolve().parents[2]
    shutil.copy(root / "docker-compose.yml", tmp_path / "docker-compose.yml")
    (tmp_path / ".env").write_text(setting)
    env = dict(os.environ)
    env.pop("POSTGRES_PASSWORD", None)
    result = subprocess.run(
        ["docker", "compose", "--profile", "scans", "--profile", "aws", "config", "--quiet"],
        cwd=tmp_path, env=env, capture_output=True, text=True,
    )
    assert result.returncode != 0
    assert "POSTGRES_PASSWORD" in result.stderr


@pytest.mark.external
def test_compose_database_accepts_only_the_configured_password(tmp_path):
    root = Path(__file__).resolve().parents[2]
    shutil.copy(root / "docker-compose.yml", tmp_path / "docker-compose.yml")
    (tmp_path / ".env").write_text("")
    env = {**os.environ, "POSTGRES_PASSWORD": "unique-password-test-only"}
    project = f"vts-password-test-{uuid.uuid4().hex}"
    compose = ["docker", "compose", "--project-name", project]
    try:
        subprocess.run(
            compose + ["up", "-d", "--wait", "--wait-timeout", "60", "--no-build",
                       "--pull", "never", "db"],
            cwd=tmp_path, env=env, capture_output=True, text=True, check=True,
        )
        def query(password):
            return subprocess.run(
                ["docker", "run", "--rm", "--network", f"{project}_default",
                 "-e", f"PGPASSWORD={password}", "--entrypoint", "psql",
                 "postgres:16-alpine", "-h", "db", "-U", "vulnthree",
                 "-d", "vulnthree", "-At", "-c", "SELECT 1"],
                cwd=tmp_path, env=env, capture_output=True, text=True,
            )

        result = query("unique-password-test-only")
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "1"
        rejected = query("vulnthree")
        assert rejected.returncode != 0
        assert "password authentication failed" in rejected.stderr
    finally:
        subprocess.run(compose + ["down", "--volumes", "--remove-orphans"],
                       cwd=tmp_path, env=env, capture_output=True, text=True, check=True)

import json
import os
import shutil
import subprocess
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

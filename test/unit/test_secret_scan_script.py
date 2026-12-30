import os
import subprocess
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check-commit-secrets.sh"


@pytest.fixture
def repository(tmp_path):
    env = os.environ.copy()
    executable = tmp_path / "gitleaks"
    executable.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$@" > "$GITLEAKS_ARGUMENTS"\n'
        'printf "%s\\n" "$MOCK_GITLEAKS_OUTPUT"\nexit "${MOCK_GITLEAKS_STATUS:-0}"\n'
    )
    executable.chmod(0o755)
    git = tmp_path / "git"
    git.write_text('#!/bin/sh\n[ "$MOCK_GIT_VALID" = yes ]\n')
    git.chmod(0o755)
    env["PATH"] = str(tmp_path) + os.pathsep + env["PATH"]
    env["GITLEAKS_ARGUMENTS"] = str(tmp_path / "arguments")
    env["MOCK_GIT_VALID"] = "yes"
    return tmp_path, env, "a" * 40


@pytest.mark.parametrize("initial", [False, True])
def test_secret_scan_uses_redacted_commit_range(repository, initial):
    root, env, base = repository
    base = "0" * 40 if initial else base
    result = subprocess.run(["sh", str(SCRIPT), base], cwd=root, env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    arguments = (root / "arguments").read_text().splitlines()
    assert "--redact=100" in arguments
    assert f"--log-opts={'--all' if initial else base + '..HEAD'}" in arguments


@pytest.mark.parametrize("base", ["bad", "b" * 40, "-1" * 20])
def test_secret_scan_fails_closed_for_invalid_or_unknown_base(repository, base):
    root, env, _ = repository
    env["MOCK_GIT_VALID"] = "no"
    result = subprocess.run(["sh", str(SCRIPT), base], cwd=root, env=env, capture_output=True, text=True)
    assert result.returncode != 0
    assert not (root / "arguments").exists()


def test_secret_scan_does_not_publish_tool_output_on_failure(repository):
    root, env, base = repository
    env["MOCK_GITLEAKS_OUTPUT"] = "sensitive-output-example"
    env["MOCK_GITLEAKS_STATUS"] = "1"
    result = subprocess.run(["sh", str(SCRIPT), base], cwd=root, env=env, capture_output=True, text=True)
    assert result.returncode == 1
    assert "sensitive-output-example" not in result.stdout + result.stderr

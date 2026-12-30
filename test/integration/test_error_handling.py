"""CLI validation failures must be explicit and nonzero without network access."""

import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(("arguments", "message"), [
    (["-sl", "missing-version"], "exact version"),
    (["-sl", "flask==not-a-version"], "invalid or unsupported requirement"),
    (["-sr", "nonexistent-file.txt"], "does not exist"),
    (["--compare-versions", "flask==2.0", "--target-versions", "3.0", "-o"], "cannot be combined"),
])
def test_invalid_cli_input_fails_without_scanning(arguments, message):
    result = subprocess.run(
        [sys.executable, str(ROOT / "vulnthree.py"), *arguments],
        capture_output=True, text=True, cwd=ROOT, timeout=30,
    )
    assert result.returncode == 2
    assert message in result.stderr.lower()

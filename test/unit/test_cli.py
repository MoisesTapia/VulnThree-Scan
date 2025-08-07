# test/unit/test_cli.py
import subprocess

def test_cli_shows_help():
    result = subprocess.run(
        ["python", "C:/Users/moise/OneDrive/Documentos/GitHub/VulnThree-Scan/vulnthree.py", "-h"],
        capture_output=True,
        text=True
    )
    assert result.returncode == 0
    assert "usage" in result.stdout.lower()
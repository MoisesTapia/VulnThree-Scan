# test/unit/test_cli.py
import subprocess

def test_cli_shows_help():
    result = subprocess.run(
        ["python3", "vulnthree.py", "--help"],  # Asegúrate que estás en la raíz del proyecto
        capture_output=True,
        text=True
    )
    assert result.returncode == 0
    assert "usage" in result.stdout.lower()  # ← por si está en minúsculas
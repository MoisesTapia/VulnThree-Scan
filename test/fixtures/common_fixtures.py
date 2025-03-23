# test/fixtures/common_fixtures.py
import pytest

@pytest.fixture
def results_con_vulnerabilidades():
    return {
        "flask": {
            "version": "2.0.0",
            "vulnerabilities": [
                {
                    "id": "OSV-123",
                    "severity": "HIGH",
                    "aliases": ["CVE-2023-1234", "OTHER-567"]
                },
                {
                    "id": "OSV-456",
                    "severity": "MEDIUM",
                    "aliases": []
                }
            ]
        }
    }

@pytest.fixture
def results_sin_vulnerabilidades():
    return {
        "requests": {
            "version": "2.25.1",
            "vulnerabilities": []
        }
    }

# test_impact_analyzer.py - Moved from test/ root

import pytest

from core.impact_analyzer import analyze_vulnerability_impact, analyze_project_vulnerabilities, generate_impact_report
from core.vulnerability_scanner import scan_vulnerabilities


@pytest.fixture(autouse=True)
def fixed_installed_packages(monkeypatch):
    monkeypatch.setattr("core.impact_analyzer.get_installed_version", lambda name: None)


def test_single_vulnerability_analysis():
    """Prueba el análisis de impacto de una sola vulnerabilidad."""
    print("=== Prueba de análisis de impacto de una sola vulnerabilidad ===")

    vuln_data = {
        "id": "CVE-2021-1234",
        "summary": "Ejemplo de vulnerabilidad crítica",
        "severity": {
            "type": "CVSS v3.1",
            "score": 9.8
        }
    }

    impact = analyze_vulnerability_impact("django", "3.2.0", vuln_data)
    assert impact["impact_level"] == "CRITICAL"
    assert impact["recommendation"] == "IMMEDIATE_FIX"
    print(f"Impacto analizado para django==3.2.0:")
    print(f"- Nivel de impacto: {impact['impact_level']}")
    print(f"- Recomendación: {impact['recommendation']}")
    print(f"- Score CVSS: {impact['cvss_score']}")


def test_project_vulnerabilities_analysis():
    """Prueba el análisis de impacto de vulnerabilidades en un proyecto."""
    print("\n=== Prueba de análisis de impacto de vulnerabilidades en un proyecto ===")

    scan_results = {
        "django": {
            "version": "3.2.0",
            "vulnerabilities": [
                {
                    "id": "CVE-2021-33203",
                    "summary": "Django vulnerable a DoS",
                    "severity": {
                        "type": "CVSS v3.1",
                        "score": 7.5
                    }
                },
                {
                    "id": "CVE-2021-33587",
                    "summary": "Django vulnerable a XSS",
                    "severity": {
                        "type": "CVSS v3.1",
                        "score": 6.1
                    }
                }
            ]
        },
        "flask": {
            "version": "2.0.0",
            "vulnerabilities": [
                {
                    "id": "CVE-2022-22965",
                    "summary": "Spring4Shell en Flask",
                    "severity": {
                        "type": "CVSS v3.1",
                        "score": 9.8
                    }
                }
            ]
        }
    }

    impact_analysis = analyze_project_vulnerabilities(scan_results)
    assert impact_analysis["summary"]["total_vulnerabilities"] == 3
    assert impact_analysis["summary"]["critical"] == 1
    assert impact_analysis["summary"]["high"] == 1
    assert impact_analysis["summary"]["medium"] == 1
    generate_impact_report(impact_analysis)


def test_multi_db_analysis():
    """Prueba el análisis de impacto con resultados de múltiples bases de datos."""
    print("\n=== Prueba de análisis de impacto con múltiples bases de datos ===")

    multi_db_results = {
        "django": {
            "version": "3.2.0",
            "sources": {
                "osv": {
                    "vulnerabilities": [
                        {
                            "id": "GHSA-1234-5678-9012",
                            "summary": "Vulnerabilidad de ejemplo en OSV",
                            "severity": {
                                "type": "CVSS v3.1",
                                "score": 5.5
                            }
                        }
                    ]
                },
                "nvd": {
                    "vulnerabilities": [
                        {
                            "id": "CVE-2021-33203",
                            "summary": "Django vulnerable a DoS",
                            "severity": {
                                "type": "CVSS v3.1",
                                "score": 7.5
                            }
                        }
                    ]
                },
                "snyk": {
                    "vulnerabilities": []
                }
            }
        }
    }

    impact_analysis = analyze_project_vulnerabilities(multi_db_results)
    assert impact_analysis["summary"]["total_vulnerabilities"] == 2
    generate_impact_report(impact_analysis)


if __name__ == "__main__":
    test_single_vulnerability_analysis()
    test_project_vulnerabilities_analysis()
    test_multi_db_analysis()

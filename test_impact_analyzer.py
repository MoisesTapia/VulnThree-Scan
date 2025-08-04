# test_impact_analyzer.py

import sys
import os

# Añadir el directorio raíz al path para poder importar los módulos
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '.'))

from core.impact_analyzer import analyze_vulnerability_impact, analyze_project_vulnerabilities, generate_impact_report
from core.vulnerability_scanner import scan_vulnerabilities

def test_single_vulnerability_analysis():
    """Prueba el análisis de impacto de una sola vulnerabilidad."""
    print("=== Prueba de análisis de impacto de una sola vulnerabilidad ===")
    
    # Datos de ejemplo de una vulnerabilidad
    vuln_data = {
        "id": "CVE-2021-1234",
        "summary": "Ejemplo de vulnerabilidad crítica",
        "severity": {
            "type": "CVSS v3.1",
            "score": 9.8
        }
    }
    
    impact = analyze_vulnerability_impact("django", "3.2.0", vuln_data)
    print(f"Impacto analizado para django==3.2.0:")
    print(f"- Nivel de impacto: {impact['impact_level']}")
    print(f"- Recomendación: {impact['recommendation']}")
    print(f"- Score CVSS: {impact['cvss_score']}")

def test_project_vulnerabilities_analysis():
    """Prueba el análisis de impacto de vulnerabilidades en un proyecto."""
    print("\n=== Prueba de análisis de impacto de vulnerabilidades en un proyecto ===")
    
    # Escanear vulnerabilidades de ejemplo
    print("Escaneando vulnerabilidades de ejemplo...")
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
    
    # Analizar impacto
    impact_analysis = analyze_project_vulnerabilities(scan_results)
    
    # Generar informe
    generate_impact_report(impact_analysis)

def test_multi_db_analysis():
    """Prueba el análisis de impacto con resultados de múltiples bases de datos."""
    print("\n=== Prueba de análisis de impacto con múltiples bases de datos ===")
    
    # Usar resultados de escaneo multi-base de datos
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
    
    # Analizar impacto
    impact_analysis = analyze_project_vulnerabilities(multi_db_results)
    
    # Generar informe
    generate_impact_report(impact_analysis)

if __name__ == "__main__":
    test_single_vulnerability_analysis()
    test_project_vulnerabilities_analysis()
    test_multi_db_analysis()

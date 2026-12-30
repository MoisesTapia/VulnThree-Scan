# test_notifier.py - Moved from test/ root

import os
import json
import pytest

from core.notifier import Notifier


@pytest.fixture(autouse=True)
def isolate_notifications(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("core.notifier.config.output_dir", str(tmp_path / "output"))
    monkeypatch.setattr(Notifier, "send_email_notification", lambda *args, **kwargs: False)


def test_basic_notifications():
    """Prueba las notificaciones básicas."""
    print("=== Prueba de notificaciones básicas ===")

    notifier = Notifier()

    notifier.add_notification("INFO", "Escaneo completado exitosamente")
    notifier.add_notification("WARNING", "Se encontraron vulnerabilidades de medio impacto",
                             {"count": 3, "libs": ["django", "flask", "requests"]})
    notifier.add_notification("CRITICAL", "Vulnerabilidad crítica detectada",
                             {"lib": "django", "version": "3.2.0", "cve": "CVE-2021-1234"})

    print(notifier.get_summary())
    notifier.save_notifications()
    assert [item["type"] for item in notifier.notifications] == ["INFO", "WARNING", "CRITICAL"]
    print("Notificaciones básicas probadas exitosamente.")


def test_vulnerability_alerts():
    """Prueba las alertas de vulnerabilidad."""
    print("\n=== Prueba de alertas de vulnerabilidad ===")

    notifier = Notifier()

    vuln_data = {
        "id": "CVE-2021-1234",
        "summary": "Ejemplo de vulnerabilidad crítica",
        "severity": {
            "type": "CVSS v3.1",
            "score": 9.8
        }
    }

    notifier.generate_vulnerability_alert("django", "3.2.0", vuln_data)
    assert notifier.notifications[0]["details"]["vulnerability_id"] == "CVE-2021-1234"
    print(notifier.get_summary())
    notifier.save_notifications("output/test_vuln_alerts.json")
    print("Alertas de vulnerabilidad probadas exitosamente.")


def test_new_vulnerability_detection():
    """Prueba la detección de nuevas vulnerabilidades."""
    print("\n=== Prueba de detección de nuevas vulnerabilidades ===")

    notifier = Notifier()

    current_results = {
        "django": {
            "version": "3.2.0",
            "vulnerabilities": [
                {
                    "id": "CVE-2021-1234",
                    "summary": "Vulnerabilidad crítica",
                    "severity": {
                        "type": "CVSS v3.1",
                        "score": 9.8
                    }
                },
                {
                    "id": "CVE-2021-5678",
                    "summary": "Vulnerabilidad de medio impacto",
                    "severity": {
                        "type": "CVSS v3.1",
                        "score": 5.5
                    }
                }
            ]
        }
    }

    previous_results = {
        "django": {
            "version": "3.2.0",
            "vulnerabilities": [
                {
                    "id": "CVE-2021-5678",
                    "summary": "Vulnerabilidad de medio impacto",
                    "severity": {
                        "type": "CVSS v3.1",
                        "score": 5.5
                    }
                }
            ]
        }
    }

    temp_file = "output/temp_previous_scan.json"
    os.makedirs("output", exist_ok=True)
    with open(temp_file, 'w', encoding='utf-8') as f:
        json.dump(previous_results, f, indent=2, ensure_ascii=False)

    new_count = notifier.check_for_new_vulnerabilities(current_results, temp_file)
    assert new_count == 1
    assert notifier.notifications[0]["details"]["vulnerability_id"] == "CVE-2021-1234"

    print(f"Se detectaron {new_count} nuevas vulnerabilidades.")
    print(notifier.get_summary())

    if os.path.exists(temp_file):
        os.remove(temp_file)

    print("Detección de nuevas vulnerabilidades probada exitosamente.")


def test_multi_db_notification():
    """Prueba las notificaciones con resultados de múltiples bases de datos."""
    print("\n=== Prueba de notificaciones con múltiples bases de datos ===")

    notifier = Notifier()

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

    new_count = notifier.check_for_new_vulnerabilities(multi_db_results)
    assert new_count == 2

    print(f"Se detectaron {new_count} nuevas vulnerabilidades.")
    print(notifier.get_summary())
    notifier.save_notifications("output/test_multi_db_notifications.json")
    print("Notificaciones con múltiples bases de datos probadas exitosamente.")


if __name__ == "__main__":
    test_basic_notifications()
    test_vulnerability_alerts()
    test_new_vulnerability_detection()
    test_multi_db_notification()

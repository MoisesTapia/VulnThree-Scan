# test_config_nvd_snyk.py - Moved from test/ root

import pytest

from core.config import config
from core.scanner import nvd_vuln_check, snyk_vuln_check


def test_config():
    """Prueba la configuración."""
    assert isinstance(config.output_dir, str) and config.output_dir
    assert isinstance(config.default_format, str) and config.default_format
    print("=== Prueba de Configuración ===")
    print(f"NVD API Key: {'Configurada' if config.get_nvd_api_key() else 'No configurada'}")
    print(f"Snyk API Key: {'Configurada' if config.get_snyk_api_key() else 'No configurada'}")
    print(f"Directorio de salida: {config.output_dir}")
    print(f"Formato predeterminado: {config.default_format}")
    print()


@pytest.mark.external
def test_nvd_integration():
    """Prueba la integración con NVD."""
    print("=== Prueba de Integración con NVD ===")

    # Probar con una librería conocida
    lib = "requests"
    version = "2.25.1"

    print(f"Buscando vulnerabilidades para {lib}=={version}")
    result = nvd_vuln_check(lib, version)

    if "error" in result:
        print(f"Error: {result['error']}")
    elif "vulnerabilities" in result and result["vulnerabilities"]:
        print(f"Encontradas {len(result['vulnerabilities'])} vulnerabilidades:")
        for vuln in result["vulnerabilities"][:3]:
            print(f"  - {vuln['id']}: {vuln.get('summary', 'No summary')[:100]}...")
    else:
        print("No se encontraron vulnerabilidades.")
    print()


@pytest.mark.external
def test_snyk_integration():
    """Prueba la integración con Snyk."""
    print("=== Prueba de Integración con Snyk ===")

    lib = "requests"
    version = "2.25.1"

    print(f"Buscando vulnerabilidades para {lib}=={version}")
    result = snyk_vuln_check(lib, version)

    if "error" in result:
        print(f"Error: {result['error']}")
    elif "vulnerabilities" in result and result["vulnerabilities"]:
        print(f"Encontradas {len(result['vulnerabilities'])} vulnerabilidades:")
        for vuln in result["vulnerabilities"][:3]:
            print(f"  - {vuln['id']}: {vuln.get('summary', 'No summary')[:100]}...")
    else:
        print("No se encontraron vulnerabilidades o no hay clave API configurada.")
    print()


def main():
    """Función principal."""
    test_config()
    test_nvd_integration()
    test_snyk_integration()


if __name__ == "__main__":
    main()

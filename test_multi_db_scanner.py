# test_multi_db_scanner.py

import sys
import os

# Añadir el directorio raíz al path para poder importar los módulos
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '.'))

from core.vulnerability_scanner import scan_vulnerabilities, scan_multiple_libraries

def test_single_library():
    """Prueba el escaneo de una sola librería."""
    print("=== Prueba de escaneo de una sola librería ===")
    result = scan_vulnerabilities("django", "3.2.0")
    print(f"Resultados para django==3.2.0:")
    print(f"- OSV: {len(result['sources']['osv'].get('vulnerabilities', []))} vulnerabilidades")
    print(f"- NVD: {len(result['sources']['nvd'].get('vulnerabilities', []))} vulnerabilidades")
    print(f"- Snyk: {len(result['sources']['snyk'].get('vulnerabilities', []))} vulnerabilidades")

def test_multiple_libraries():
    """Prueba el escaneo de múltiples librerías."""
    print("\n=== Prueba de escaneo de múltiples librerías ===")
    lib_list = ["flask==2.0.0", "requests==2.25.0"]
    results = scan_multiple_libraries(lib_list)
    
    for lib, data in results.items():
        print(f"\nResultados para {lib}:")
        print(f"- OSV: {len(data['sources']['osv'].get('vulnerabilities', []))} vulnerabilidades")
        print(f"- NVD: {len(data['sources']['nvd'].get('vulnerabilities', []))} vulnerabilidades")
        print(f"- Snyk: {len(data['sources']['snyk'].get('vulnerabilities', []))} vulnerabilidades")

if __name__ == "__main__":
    test_single_library()
    test_multiple_libraries()

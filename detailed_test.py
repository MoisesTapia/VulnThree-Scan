# detailed_test.py

import sys
import os

# Añadir el directorio raíz al path para poder importar los módulos
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '.'))

from core.vulnerability_scanner import scan_vulnerabilities, scan_multiple_libraries

def print_detailed_vulnerabilities(lib, version, results):
    """Imprime detalles de las vulnerabilidades encontradas."""
    print(f"\n=== Resultados detallados para {lib}=={version} ===")
    
    for source, data in results.get("sources", {}).items():
        print(f"\n{source.upper()} ({len(data.get('vulnerabilities', []))} vulnerabilidades):")
        
        if "error" in data:
            print(f"  ❌ Error: {data['error']}")
            continue
            
        for vuln in data.get("vulnerabilities", []):
            print(f"  - ID: {vuln.get('id', 'N/A')}")
            summary = vuln.get('summary', 'No description available')
            if summary:
                print(f"    Resumen: {summary[:100]}...")
            else:
                print(f"    Resumen: No description available")
            if "severity" in vuln:
                if isinstance(vuln["severity"], dict):
                    print(f"    Severidad: {vuln['severity'].get('type', 'N/A')} - {vuln['severity'].get('score', 'N/A')}")
                else:
                    print(f"    Severidad: {vuln['severity']}")
            print()

def test_detailed_single_library():
    """Prueba el escaneo detallado de una sola librería."""
    print("=== Prueba de escaneo detallado de una sola librería ===")
    result = scan_vulnerabilities("django", "3.2.0")
    print_detailed_vulnerabilities("django", "3.2.0", result)

def test_detailed_multiple_libraries():
    """Prueba el escaneo detallado de múltiples librerías."""
    print("\n=== Prueba de escaneo detallado de múltiples librerías ===")
    lib_list = ["flask==2.0.0", "requests==2.25.0"]
    results = scan_multiple_libraries(lib_list)
    
    for lib, data in results.items():
        version = data.get("version", "unknown")
        print_detailed_vulnerabilities(lib, version, data)

if __name__ == "__main__":
    test_detailed_single_library()
    test_detailed_multiple_libraries()

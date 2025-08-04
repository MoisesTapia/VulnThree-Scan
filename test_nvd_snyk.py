import sys
import os

# Añadir el directorio core al path para poder importar scanner
sys.path.append(os.path.join(os.path.dirname(__file__), 'core'))

from scanner import nvd_vuln_check, snyk_vuln_check

# Prueba de consulta a NVD
print("Probando consulta a NVD...")
result_nvd = nvd_vuln_check("django", "3.2.0", "test_api_key")
print(f"Resultado NVD: {result_nvd}")

# Prueba de consulta a Snyk (sin clave API)
print("\nProbando consulta a Snyk (sin clave API)...")
result_snyk = snyk_vuln_check("django", "3.2.0")
print(f"Resultado Snyk: {result_snyk}")

# Prueba de consulta a Snyk (con clave API ficticia)
print("\nProbando consulta a Snyk (con clave API ficticia)...")
result_snyk_api = snyk_vuln_check("django", "3.2.0", "test_api_key")
print(f"Resultado Snyk con API: {result_snyk_api}")

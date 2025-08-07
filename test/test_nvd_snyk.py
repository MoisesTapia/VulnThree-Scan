import sys
import os

# Add the core directory to the path to import scanner
sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'core'))

from scanner import nvd_vuln_check, snyk_vuln_check

# Testing NVD query...
print("Testing NVD query...")
result_nvd = nvd_vuln_check("django", "3.2.0", "test_api_key")
print(f"NVD Result: {result_nvd}")

# Testing Snyk query (without API key)
print("\nTesting Snyk query (without API key)...")
result_snyk = snyk_vuln_check("django", "3.2.0")
print(f"Snyk Result: {result_snyk}")

# Testing Snyk query (with fake API key)
print("\nTesting Snyk query (with fake API key)...")
result_snyk_api = snyk_vuln_check("django", "3.2.0", "test_api_key")
print(f"Snyk Result with API: {result_snyk_api}")

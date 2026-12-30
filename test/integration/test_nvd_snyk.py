# test_nvd_snyk.py - Moved from test/ root

import pytest

from core.scanner import nvd_vuln_check, snyk_vuln_check

pytestmark = pytest.mark.external


def test_nvd_query():
    """Testing NVD query."""
    print("Testing NVD query...")
    result_nvd = nvd_vuln_check("django", "3.2.0", "test_api_key")
    print(f"NVD Result: {result_nvd}")


def test_snyk_query_no_key():
    """Testing Snyk query without API key."""
    print("\nTesting Snyk query (without API key)...")
    result_snyk = snyk_vuln_check("django", "3.2.0")
    print(f"Snyk Result: {result_snyk}")


def test_snyk_query_with_key():
    """Testing Snyk query with fake API key."""
    print("\nTesting Snyk query (with fake API key)...")
    result_snyk_api = snyk_vuln_check("django", "3.2.0", "test_api_key")
    print(f"Snyk Result with API: {result_snyk_api}")


if __name__ == "__main__":
    test_nvd_query()
    test_snyk_query_no_key()
    test_snyk_query_with_key()

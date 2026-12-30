"""Test script for Snyk public vulnerability check"""

import pytest

from core.scanner import snyk_public_vuln_check

pytestmark = pytest.mark.external


def test_snyk_public_check():
    """Test the Snyk public vulnerability check function."""
    print("Testing Snyk public vulnerability check...")

    # Test with a known package and version that might have vulnerabilities
    lib = "urllib3"
    version = "1.26.5"

    print(f"Checking vulnerabilities for {lib}=={version}")
    result = snyk_public_vuln_check(lib, version)
    print("Result:")
    print(result)

    # Test with another package
    lib2 = "requests"
    version2 = "2.25.0"

    print(f"\nChecking vulnerabilities for {lib2}=={version2}")
    result2 = snyk_public_vuln_check(lib2, version2)
    print("Result:")
    print(result2)


if __name__ == "__main__":
    test_snyk_public_check()

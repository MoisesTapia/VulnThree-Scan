import sys
import os

# Add the core directory to the path so we can import scanner
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'core'))

# Now we can import the function directly
from scanner import snyk_public_vuln_check

def test_snyk_public_check():
    """Test the Snyk public vulnerability check function."""
    print("Testing Snyk public vulnerability check...")
    
    # Test with a known package and version that might have vulnerabilities
    # Using urllib3 as an example since it's commonly used and might have reported vulnerabilities
    lib = "urllib3"
    version = "1.26.5"  # An older version that might have vulnerabilities
    
    print(f"Checking vulnerabilities for {lib}=={version}")
    result = snyk_public_vuln_check(lib, version)
    
    print("Result:")
    print(result)
    
    # Test with a package that might not have vulnerabilities
    lib2 = "requests"
    version2 = "2.25.0"  # An older version
    
    print(f"\nChecking vulnerabilities for {lib2}=={version2}")
    result2 = snyk_public_vuln_check(lib2, version2)
    
    print("Result:")
    print(result2)

if __name__ == "__main__":
    test_snyk_public_check()

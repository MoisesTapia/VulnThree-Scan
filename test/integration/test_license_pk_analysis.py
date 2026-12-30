# test/integration/test_license_pk_analysis.py
import sys
import os
import subprocess
import tempfile
import pytest

# Add the project root to the path so we can run the CLI
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))


@pytest.mark.external
def test_license_analysis_pk_option():
    """Test license analysis with --check-licenses-pk option"""
    # Run the CLI with license analysis for a common package using --check-licenses-pk
    result = subprocess.run([
        sys.executable, "vulnthree.py", "--check-licenses-pk", "requests"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    # Should show package license information
    assert ("Package" in result.stdout or 
            "License" in result.stdout or 
            "license" in result.stdout.lower())
    print("✓ License analysis with --check-licenses-pk test passed")


@pytest.mark.external
def test_license_analysis_pk_with_version():
    """Test license analysis with --check-licenses-pk option and specific version"""
    # Run the CLI with license analysis for a specific package version using --check-licenses-pk
    result = subprocess.run([
        sys.executable, "vulnthree.py", "--check-licenses-pk", "requests==2.25.1"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    # Should show package license information
    assert ("Package" in result.stdout or 
            "License" in result.stdout or 
            "license" in result.stdout.lower())
    print("✓ License analysis with --check-licenses-pk and version test passed")


def test_license_pk_options_help():
    """Test that --check-licenses-pk option appears in help"""
    # Run the CLI with help option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "--help"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "--check-licenses-pk" in result.stdout, f"License PK option not found in help: {result.stdout}"
    print("✓ License PK options help test passed")


def run_all_tests():
    """Run all license PK analysis tests"""
    print("Running license PK analysis integration tests...")
    
    test_license_pk_options_help()
    test_license_analysis_pk_option()
    test_license_analysis_pk_with_version()
    
    print("All license PK analysis integration tests passed! ✅")


if __name__ == "__main__":
    run_all_tests()

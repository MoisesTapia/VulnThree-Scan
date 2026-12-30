import sys
import os
import subprocess
import tempfile
import pytest

# Add the project root to the path so we can run the CLI
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))


@pytest.mark.external
def test_license_analysis_single_package():
    """Test license analysis for a single package"""
    # Run the CLI with license analysis for a common package
    result = subprocess.run([
        sys.executable, "vulnthree.py", "--check-licenses", "-sl", "requests"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "Package" in result.stdout, f"Expected output not found in stdout: {result.stdout}"
    assert "License" in result.stdout, f"Expected output not found in stdout: {result.stdout}"
    print("✓ License analysis for single package test passed")


@pytest.mark.external
def test_license_analysis_requirements_file():
    """Test license analysis from requirements file"""
    # Create a temporary requirements file
    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
        f.write("requests\n")
        f.write("click\n")
        requirements_file = f.name
    
    try:
        # Run the CLI with license analysis from requirements file
        result = subprocess.run([
            sys.executable, "vulnthree.py", "--check-licenses-file", requirements_file
        ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
        
        # Check that the command executed successfully
        assert result.returncode == 0, f"Command failed with return code {result.returncode}"
        assert "Package" in result.stdout, f"Expected output not found in stdout: {result.stdout}"
        assert "License" in result.stdout, f"Expected output not found in stdout: {result.stdout}"
        print("✓ License analysis from requirements file test passed")
    finally:
        # Clean up the temporary file
        os.unlink(requirements_file)


def test_license_analysis_help():
    """Test that license analysis options appear in help"""
    # Run the CLI with help option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "--help"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "--check-licenses" in result.stdout, f"License analysis option not found in help: {result.stdout}"
    assert "--check-licenses-file" in result.stdout, f"License analysis file option not found in help: {result.stdout}"
    print("✓ License analysis help test passed")


def run_all_tests():
    """Run all license analysis tests"""
    print("Running license analysis integration tests...")
    
    test_license_analysis_help()
    test_license_analysis_single_package()
    test_license_analysis_requirements_file()
    
    print("All license analysis integration tests passed! ✅")


if __name__ == "__main__":
    run_all_tests()

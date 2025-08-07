# test/integration/test_error_handling.py
import sys
import os
import subprocess
import tempfile

# Add the project root to the path so we can run the CLI
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))


def test_nonexistent_package_scan():
    """Test scanning a nonexistent package"""
    # Run the CLI with a nonexistent package
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-sl", "this-package-does-not-exist-12345"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Should handle the error gracefully
    assert result.returncode == 0 or result.returncode == 1, f"Unexpected return code: {result.returncode}"
    print("✓ Nonexistent package scan test passed")


def test_invalid_version_scan():
    """Test scanning with an invalid version"""
    # Run the CLI with an invalid version
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-sl", "flask==999.999.999"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Should handle the error gracefully
    assert result.returncode == 0 or result.returncode == 1, f"Unexpected return code: {result.returncode}"
    print("✓ Invalid version scan test passed")


def test_nonexistent_requirements_file():
    """Test scanning a nonexistent requirements file"""
    # Run the CLI with a nonexistent requirements file
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-sr", "nonexistent-file.txt"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Should handle the error gracefully
    assert result.returncode == 0 or result.returncode == 1, f"Unexpected return code: {result.returncode}"
    print("✓ Nonexistent requirements file scan test passed")


def test_invalid_combination_of_options():
    """Test invalid combination of options"""
    # Run the CLI with conflicting options
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-dt", "flask==2.0.0", "-sr", "requirements.txt"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Should handle the error gracefully
    assert result.returncode == 0 or result.returncode == 1, f"Unexpected return code: {result.returncode}"
    print("✓ Invalid combination of options test passed")


def run_all_tests():
    """Run all error handling tests"""
    print("Running error handling integration tests...")
    
    test_nonexistent_package_scan()
    test_invalid_version_scan()
    test_nonexistent_requirements_file()
    test_invalid_combination_of_options()
    
    print("All error handling integration tests passed! ✅")


if __name__ == "__main__":
    run_all_tests()

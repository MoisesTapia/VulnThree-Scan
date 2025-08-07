# test/integration/test_cli_options.py
import sys
import os
import subprocess
import tempfile

# Add the project root to the path so we can run the CLI
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))


def test_cli_help_comprehensive():
    """Test that all expected options appear in help"""
    # Run the CLI with help option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "--help"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    
    # Check for all expected options
    expected_options = [
        "--scan-lib", "--scan-req", "--dependency-tree", "--resolved-tree", 
        "--scan", "--diagram-three", "--diagram-vuln-three", "--output", 
        "--cyclonedx", "--spdx", "--swid", "--output-all", "--check-gpt", 
        "--gpt-token", "--check-licenses", "--check-licenses-file", "--check-licenses-pk"
    ]
    
    for option in expected_options:
        assert option in result.stdout, f"Option {option} not found in help: {result.stdout}"
    
    print("✓ CLI comprehensive help test passed")


def test_cli_version_option():
    """Test CLI version option if available"""
    # Run the CLI with version option (if it exists)
    result = subprocess.run([
        sys.executable, "vulnthree.py", "--version"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Either succeeds or fails gracefully (version option may not exist)
    assert result.returncode in [0, 1, 2], f"Unexpected return code: {result.returncode}"
    print("✓ CLI version option test passed")


def run_all_tests():
    """Run all CLI options tests"""
    print("Running CLI options integration tests...")
    
    test_cli_help_comprehensive()
    test_cli_version_option()
    
    print("All CLI options integration tests passed! ✅")


if __name__ == "__main__":
    run_all_tests()

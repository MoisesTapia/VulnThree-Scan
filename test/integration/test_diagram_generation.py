# test/integration/test_diagram_generation.py
import sys
import os
import subprocess
import tempfile
import pytest

# Add the project root to the path so we can run the CLI
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))


@pytest.mark.external
def test_diagram_three_generation():
    """Test dependency diagram generation"""
    # Run the CLI with diagram generation option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-sl", "flask==2.0.0", "-d", "--allow-unsafe-build"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "Generating diagram" in result.stdout or "diagram" in result.stdout.lower()
    print("✓ Dependency diagram generation test passed")


@pytest.mark.external
def test_diagram_vuln_three_generation():
    """Test vulnerability diagram generation"""
    # Run the CLI with vulnerability diagram generation option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-sl", "flask==2.0.0", "-dv"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "Generating" in result.stdout and "diagram" in result.stdout.lower()
    print("✓ Vulnerability diagram generation test passed")


def test_diagram_options_help():
    """Test that diagram options appear in help"""
    # Run the CLI with help option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "--help"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "--diagram-three" in result.stdout, f"Diagram three option not found in help: {result.stdout}"
    assert "--diagram-vuln-three" in result.stdout, f"Diagram vuln three option not found in help: {result.stdout}"
    print("✓ Diagram options help test passed")


def run_all_tests():
    """Run all diagram generation tests"""
    print("Running diagram generation integration tests...")
    
    test_diagram_options_help()
    test_diagram_three_generation()
    test_diagram_vuln_three_generation()
    
    print("All diagram generation integration tests passed! ✅")


if __name__ == "__main__":
    run_all_tests()

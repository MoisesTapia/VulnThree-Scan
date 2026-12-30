# test/integration/test_dependency_tree.py
import sys
import os
import subprocess
import pytest

# Add the project root to the path so we can run the CLI
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))


@pytest.mark.external
def test_dependency_tree_declared():
    """Test dependency tree for declared dependencies"""
    # Run the CLI with dependency tree option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-dt", "flask==2.0.0", "--allow-unsafe-build"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "Dependencies for" in result.stdout or "dependencies" in result.stdout.lower()
    print("✓ Dependency tree declared test passed")


@pytest.mark.external
def test_dependency_tree_resolved():
    """Test dependency tree for resolved dependencies"""
    # Run the CLI with resolved tree option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-rt", "flask==2.0.0", "--allow-unsafe-build"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "Dependencies for" in result.stdout or "dependencies" in result.stdout.lower()
    print("✓ Dependency tree resolved test passed")


@pytest.mark.external
def test_dependency_tree_with_scan():
    """Test dependency tree with scan option"""
    # Run the CLI with resolved tree and scan options
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-rt", "flask==2.0.0", "--scan", "--allow-unsafe-build"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    # Should show either dependencies or scan results
    assert ("Dependencies for" in result.stdout or 
            "dependencies" in result.stdout.lower() or 
            "vulnerabilities" in result.stdout.lower())
    print("✓ Dependency tree with scan test passed")


def test_dependency_tree_help():
    """Test that dependency tree options appear in help"""
    # Run the CLI with help option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "--help"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "--dependency-tree" in result.stdout, f"Dependency tree option not found in help: {result.stdout}"
    assert "--resolved-tree" in result.stdout, f"Resolved tree option not found in help: {result.stdout}"
    print("✓ Dependency tree help test passed")


def run_all_tests():
    """Run all dependency tree tests"""
    print("Running dependency tree integration tests...")
    
    test_dependency_tree_help()
    test_dependency_tree_declared()
    test_dependency_tree_resolved()
    test_dependency_tree_with_scan()
    
    print("All dependency tree integration tests passed! ✅")


if __name__ == "__main__":
    run_all_tests()

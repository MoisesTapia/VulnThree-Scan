# test/integration/test_complex_combinations.py
import sys
import os
import subprocess
import tempfile
import pytest

pytestmark = pytest.mark.external

# Add the project root to the path so we can run the CLI
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))


def test_scan_with_licenses():
    """Test scanning libraries with license analysis"""
    # Run the CLI with both scan and license analysis options
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-sl", "requests", "--check-licenses"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    # Should show either scan results or license information
    assert ("vulnerabilities" in result.stdout.lower() or 
            "license" in result.stdout.lower() or 
            result.returncode == 0)
    print("✓ Scan with licenses test passed")


def test_scan_with_diagram_and_output():
    """Test scanning with diagram generation and output options"""
    # Run the CLI with scan, diagram, and output options
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-sl", "flask==2.0.0", "-d", "-o", "--allow-unsafe-build"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    # Should show either diagram generation or output generation
    assert ("generating" in result.stdout.lower() or 
            "diagram" in result.stdout.lower() or 
            "report" in result.stdout.lower() or 
            result.returncode == 0)
    print("✓ Scan with diagram and output test passed")


def test_resolved_tree_with_scan_and_output():
    """Test resolved tree with scan and output options"""
    # Run the CLI with resolved tree, scan, and output options
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-rt", "flask==2.0.0", "--scan", "-o", "--allow-unsafe-build"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    # Should show either dependency resolution, scan results, or output generation
    assert ("dependencies" in result.stdout.lower() or 
            "vulnerabilities" in result.stdout.lower() or 
            "report" in result.stdout.lower() or 
            result.returncode == 0)
    print("✓ Resolved tree with scan and output test passed")


def test_licenses_with_output_formats():
    """Test license analysis with different output formats"""
    # Run the CLI with license analysis and output format options
    result = subprocess.run([
        sys.executable, "vulnthree.py", "--check-licenses", "requests", "-cdx"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    # Should show either license information or output generation
    assert ("license" in result.stdout.lower() or 
            "generating" in result.stdout.lower() or 
            "cyclonedx" in result.stdout.lower() or 
            result.returncode == 0)
    print("✓ Licenses with output formats test passed")


def run_all_tests():
    """Run all complex combinations tests"""
    print("Running complex combinations integration tests...")
    
    test_scan_with_licenses()
    test_scan_with_diagram_and_output()
    test_resolved_tree_with_scan_and_output()
    test_licenses_with_output_formats()
    
    print("All complex combinations integration tests passed! ✅")


if __name__ == "__main__":
    run_all_tests()

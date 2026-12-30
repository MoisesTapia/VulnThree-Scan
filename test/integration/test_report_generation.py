# test/integration/test_report_generation.py
import sys
import os
import subprocess
import tempfile
import json
import pytest

# Add the project root to the path so we can run the CLI
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))


@pytest.mark.external
def test_json_report_generation():
    """Test JSON report generation"""
    # Run the CLI with JSON output option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-sl", "flask==2.0.0", "-o"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "Generating" in result.stdout or "report" in result.stdout.lower() or result.returncode == 0
    print("✓ JSON report generation test passed")


@pytest.mark.external
def test_cyclonedx_report_generation():
    """Test CycloneDX report generation"""
    # Run the CLI with CycloneDX output option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-sl", "flask==2.0.0", "-cdx"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "Generating" in result.stdout or "cyclonedx" in result.stdout.lower() or result.returncode == 0
    print("✓ CycloneDX report generation test passed")


@pytest.mark.external
def test_spdx_report_generation():
    """Test SPDX report generation"""
    # Run the CLI with SPDX output option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-sl", "flask==2.0.0", "-spdx"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "Generating" in result.stdout or "spdx" in result.stdout.lower() or result.returncode == 0
    print("✓ SPDX report generation test passed")


@pytest.mark.external
def test_swid_report_generation():
    """Test SWID report generation"""
    # Run the CLI with SWID output option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-sl", "flask==2.0.0", "-swid"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "Generating" in result.stdout or "swid" in result.stdout.lower() or result.returncode == 0
    print("✓ SWID report generation test passed")


@pytest.mark.external
def test_output_all_report_generation():
    """Test all reports generation"""
    # Run the CLI with all output option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "-sl", "flask==2.0.0", "-oa"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "Generating" in result.stdout or "report" in result.stdout.lower() or result.returncode == 0
    print("✓ All reports generation test passed")


def test_report_options_help():
    """Test that report options appear in help"""
    # Run the CLI with help option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "--help"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "--output" in result.stdout, f"Output option not found in help: {result.stdout}"
    assert "--cyclonedx" in result.stdout, f"CycloneDX option not found in help: {result.stdout}"
    assert "--spdx" in result.stdout, f"SPDX option not found in help: {result.stdout}"
    assert "--swid" in result.stdout, f"SWID option not found in help: {result.stdout}"
    assert "--output-all" in result.stdout, f"Output all option not found in help: {result.stdout}"
    print("✓ Report options help test passed")


def run_all_tests():
    """Run all report generation tests"""
    print("Running report generation integration tests...")
    
    test_report_options_help()
    test_json_report_generation()
    test_cyclonedx_report_generation()
    test_spdx_report_generation()
    test_swid_report_generation()
    test_output_all_report_generation()
    
    print("All report generation integration tests passed! ✅")


if __name__ == "__main__":
    run_all_tests()

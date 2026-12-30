# test/integration/test_gpt_analysis.py
import sys
import os
import subprocess
import tempfile

# Add the project root to the path so we can run the CLI
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))


def test_gpt_analysis_help():
    """Test that GPT analysis options appear in help"""
    # Run the CLI with help option
    result = subprocess.run([
        sys.executable, "vulnthree.py", "--help"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Check that the command executed successfully
    assert result.returncode == 0, f"Command failed with return code {result.returncode}"
    assert "--check-gpt" in result.stdout, f"Check GPT option not found in help: {result.stdout}"
    assert "--gpt-token" in result.stdout, f"GPT token option not found in help: {result.stdout}"
    print("✓ GPT analysis help test passed")


def test_gpt_analysis_options_presence():
    """Test that GPT analysis options are present in CLI (without actually running GPT)"""
    # Run the CLI with GPT option to check it's recognized
    result = subprocess.run([
        sys.executable, "vulnthree.py", "--check-gpt"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Should fail because no libraries are specified, but should recognize the option
    # We're just checking that the option is recognized, not actually running GPT analysis
    assert "unrecognized arguments" not in result.stderr.lower()
    print("✓ GPT analysis options presence test passed")


def test_gpt_token_option_presence():
    """Test that GPT token option is present in CLI"""
    # Run the CLI with GPT token option to check it's recognized
    result = subprocess.run([
        sys.executable, "vulnthree.py", "--gpt-token", "test-token"
    ], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), '..', '..'))
    
    # Should fail because no action is specified, but should recognize the option
    assert "unrecognized arguments" not in result.stderr.lower()
    print("✓ GPT token option presence test passed")


def run_all_tests():
    """Run all GPT analysis tests"""
    print("Running GPT analysis integration tests...")
    
    test_gpt_analysis_help()
    test_gpt_analysis_options_presence()
    test_gpt_token_option_presence()
    
    print("All GPT analysis integration tests passed! ✅")


if __name__ == "__main__":
    run_all_tests()

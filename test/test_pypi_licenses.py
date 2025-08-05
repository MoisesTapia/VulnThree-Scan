#!/usr/bin/env python3
"""Test script for PyPI license fetching functionality"""

import sys
import os

# Add the core directory to the path so we can import the license analyzer
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'core'))

from license_analyzer import get_package_license_from_pypi, analyze_single_package

def test_pypi_license_fetching():
    """Test PyPI license fetching functionality"""
    print("Testing PyPI license fetching functionality...")
    
    # Test 1: Fetch license for latest Flask version
    print("\n1. Testing Flask (latest version)")
    result = analyze_single_package("flask", force_pypi=True)
    print(f"   Name: {result['name']}")
    print(f"   Version: {result['version']}")
    print(f"   License: {result['licenses']}")
    print(f"   Classification: {result['license_classification']}")
    
    # Test 2: Fetch license for specific Flask version
    print("\n2. Testing Flask==2.0.0")
    result = analyze_single_package("flask", force_pypi=True, version="2.0.0")
    print(f"   Name: {result['name']}")
    print(f"   Version: {result['version']}")
    print(f"   License: {result['licenses']}")
    print(f"   Classification: {result['license_classification']}")
    
    # Test 3: Test with a package that doesn't exist
    print("\n3. Testing non-existent package")
    result = analyze_single_package("this-package-does-not-exist-12345", force_pypi=True)
    print(f"   Name: {result['name']}")
    print(f"   Version: {result['version']}")
    print(f"   License: {result['licenses']}")
    print(f"   Classification: {result['license_classification']}")
    
    # Test 4: Test with a specific version that doesn't exist
    print("\n4. Testing Flask with non-existent version")
    result = analyze_single_package("flask", force_pypi=True, version="999.999.999")
    print(f"   Name: {result['name']}")
    print(f"   Version: {result['version']}")
    print(f"   License: {result['licenses']}")
    print(f"   Classification: {result['license_classification']}")
    
    print("\nAll tests completed.")

if __name__ == "__main__":
    test_pypi_license_fetching()

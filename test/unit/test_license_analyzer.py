import sys
import os
import unittest
from unittest.mock import patch, MagicMock

# Add the project root to the path so we can import the license_analyzer module
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))

from core.license_analyzer import (
    normalize_license_name,
    find_license_from_classifier,
    get_package_license_info,
    classify_license,
    analyze_single_package,
    analyze_requirements_file,
    get_license_summary,
    get_problematic_licenses,
    format_license_results,
    PERMISSIVE_LICENSES,
    COPYLEFT_LICENSES,
    RESTRICTIVE_LICENSES,
    UNKNOWN_LICENSE
)


class TestLicenseAnalyzer(unittest.TestCase):
    
    def test_normalize_license_name(self):
        """Test license name normalization"""
        # Test known mappings
        self.assertEqual(normalize_license_name("MIT"), "MIT License")
        self.assertEqual(normalize_license_name("Apache 2.0"), "Apache Software License")
        self.assertEqual(normalize_license_name("BSD"), "BSD License")
        
        # Test unknown license
        self.assertEqual(normalize_license_name("Custom License"), "Custom License")
        self.assertEqual(normalize_license_name(UNKNOWN_LICENSE), UNKNOWN_LICENSE)
        
    def test_find_license_from_classifier(self):
        """Test extracting licenses from classifiers"""
        classifiers = [
            "Development Status :: 5 - Production/Stable",
            "License :: OSI Approved :: MIT License",
            "License :: OSI Approved :: Apache Software License",
            "Programming Language :: Python :: 3"
        ]
        
        licenses = find_license_from_classifier(classifiers)
        self.assertIn("MIT License", licenses)
        self.assertIn("Apache Software License", licenses)
        self.assertEqual(len(licenses), 2)
        
    def test_classify_license(self):
        """Test license classification"""
        # Test permissive licenses
        self.assertEqual(classify_license("MIT License"), "Permissive")
        self.assertEqual(classify_license("Apache Software License"), "Permissive")
        
        # Test copyleft licenses
        self.assertEqual(classify_license("GNU General Public License v3 (GPLv3)"), "Copyleft")
        self.assertEqual(classify_license("GNU Lesser General Public License v3 (LGPLv3)"), "Copyleft")
        
        # Test restrictive licenses
        self.assertEqual(classify_license("GNU Affero General Public License v3 (AGPLv3)"), "Restrictive")
        
        # Test unknown license
        self.assertEqual(classify_license("Custom License"), "Unknown")
        self.assertEqual(classify_license(UNKNOWN_LICENSE), "Unknown")
        
    @patch('core.license_analyzer.importlib.metadata.distribution')
    def test_get_package_license_info_success(self, mock_distribution):
        """Test successful package license info retrieval"""
        # Mock the distribution object
        mock_dist = MagicMock()
        mock_metadata = MagicMock()
        mock_metadata.get.side_effect = lambda key, default: {
            "Name": "test-package",
            "Version": "1.0.0",
            "License": "MIT License",
            "Author": "Test Author",
            "Home-page": "https://example.com"
        }.get(key, default)
        mock_metadata.get_all.return_value = ["License :: OSI Approved :: MIT License"]
        mock_dist.metadata = mock_metadata
        mock_distribution.return_value = mock_dist
        
        result = get_package_license_info("test-package")
        
        self.assertEqual(result["name"], "test-package")
        self.assertEqual(result["version"], "1.0.0")
        self.assertEqual(result["license"], "MIT License")
        self.assertEqual(result["author"], "Test Author")
        self.assertEqual(result["home_page"], "https://example.com")
        self.assertIn("MIT License", result["licenses"])
        
    @patch('core.license_analyzer.importlib.metadata.distribution')
    def test_get_package_license_info_not_found(self, mock_distribution):
        """Test package not found error handling"""
        from importlib.metadata import PackageNotFoundError
        mock_distribution.side_effect = PackageNotFoundError("test-package")
        
        result = get_package_license_info("test-package")
        
        self.assertEqual(result["name"], "test-package")
        self.assertEqual(result["version"], "Not Installed")
        self.assertEqual(result["license"], UNKNOWN_LICENSE)
        self.assertIn("error", result)
        
    def test_get_license_summary(self):
        """Test license summary generation"""
        test_results = [
            {"license_classification": "Permissive"},
            {"license_classification": "Copyleft"},
            {"license_classification": "Permissive"},
            {"license_classification": "Unknown"}
        ]
        
        summary = get_license_summary(test_results)
        
        self.assertEqual(summary["Permissive"], 2)
        self.assertEqual(summary["Copyleft"], 1)
        self.assertEqual(summary["Unknown"], 1)
        
    def test_get_problematic_licenses(self):
        """Test identification of problematic licenses"""
        test_results = [
            {"name": "package1", "is_problematic": True},
            {"name": "package2", "is_problematic": False},
            {"name": "package3", "is_problematic": True}
        ]
        
        problematic = get_problematic_licenses(test_results)
        
        self.assertEqual(len(problematic), 2)
        self.assertEqual(problematic[0]["name"], "package1")
        self.assertEqual(problematic[1]["name"], "package3")
        
    def test_format_license_results(self):
        """Test formatting of license results"""
        test_results = [
            {
                "name": "test-package",
                "version": "1.0.0",
                "licenses": "MIT License",
                "license_classification": "Permissive",
                "is_problematic": False
            }
        ]
        
        formatted = format_license_results(test_results)
        
        self.assertIn("test-package", formatted)
        self.assertIn("MIT License", formatted)
        self.assertIn("Permissive", formatted)
        self.assertIn("License Summary", formatted)


if __name__ == '__main__':
    unittest.main()

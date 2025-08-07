import importlib.metadata
import sys
import re
from typing import Dict, List, Set, Tuple, Optional
from collections import defaultdict
import subprocess
import requests
from packaging import version

# License classification constants
PERMISSIVE_LICENSES = {
    "MIT License", "MIT", "Apache Software License", "Apache 2.0", "BSD License", 
    "BSD", "ISC License", "ISC", "Mozilla Public License 2.0", "MPL 2.0",
    "Python Software Foundation License", "PSF License"
}

COPYLEFT_LICENSES = {
    "GNU General Public License v3 (GPLv3)", "GPLv3", "GNU General Public License v2 (GPLv2)", "GPLv2",
    "GNU Lesser General Public License v3 (LGPLv3)", "LGPLv3", "GNU Lesser General Public License v2 (LGPLv2)", "LGPLv2",
    "Mozilla Public License 1.1 (MPL 1.1)", "MPL 1.1", "Eclipse Public License 2.0", "EPL 2.0"
}

RESTRICTIVE_LICENSES = {
    "GNU Affero General Public License v3 (AGPLv3)", "AGPLv3", "Common Development and Distribution License (CDDL)", "CDDL",
    "Eclipse Public License 1.0", "EPL 1.0", "Microsoft Public License (Ms-PL)", "Ms-PL"
}

UNKNOWN_LICENSE = "UNKNOWN"


def normalize_license_name(license_str: str) -> str:
    """Normalize license names to standard forms"""
    if not license_str or license_str == UNKNOWN_LICENSE:
        return UNKNOWN_LICENSE
    
    # Remove extra whitespace and normalize case
    license_str = license_str.strip()
    
    # Handle common variations
    license_mapping = {
        "MIT": "MIT License",
        "Apache 2.0": "Apache Software License",
        "BSD": "BSD License",
        "ISC": "ISC License",
        "GPLv3": "GNU General Public License v3 (GPLv3)",
        "GPLv2": "GNU General Public License v2 (GPLv2)",
        "LGPLv3": "GNU Lesser General Public License v3 (LGPLv3)",
        "LGPLv2": "GNU Lesser General Public License v2 (LGPLv2)",
        "AGPLv3": "GNU Affero General Public License v3 (AGPLv3)",
        "MPL 2.0": "Mozilla Public License 2.0",
        "MPL 1.1": "Mozilla Public License 1.1 (MPL 1.1)",
        "EPL 2.0": "Eclipse Public License 2.0",
        "EPL 1.0": "Eclipse Public License 1.0",
        "PSF License": "Python Software Foundation License",
    }
    
    return license_mapping.get(license_str, license_str)


def find_license_from_classifier(classifiers: List[str]) -> List[str]:
    """Extract license names from package classifiers"""
    licenses = []
    try:
        for classifier in filter(lambda c: c.startswith("License"), classifiers):
            # Extract the last part after "License :: "
            parts = classifier.split(" :: ")
            if len(parts) > 1:
                license_name = parts[-1]
                # Skip generic "OSI Approved" classifier
                if license_name != "OSI Approved":
                    licenses.append(license_name)
    except Exception as e:
        print(f"Warning: Error processing classifiers: {e}", file=sys.stderr)
    
    return licenses


def get_package_license_info(package_name: str) -> Dict[str, str]:
    """Get license information for a single package"""
    try:
        # Get package distribution
        dist = importlib.metadata.distribution(package_name)
        
        # Get metadata
        metadata = dist.metadata
        
        # Extract basic info
        pkg_info = {
            "name": metadata.get("Name", package_name),
            "version": metadata.get("Version", "Unknown"),
            "license": metadata.get("License", UNKNOWN_LICENSE),
            "author": metadata.get("Author", "Unknown"),
            "home_page": metadata.get("Home-page", "Unknown"),
        }
        
        # Get classifiers
        classifiers = metadata.get_all("Classifier", [])
        
        # Extract licenses from classifiers
        classifier_licenses = find_license_from_classifier(classifiers)
        
        # Use classifier licenses if available, otherwise use metadata license
        if classifier_licenses:
            pkg_info["licenses"] = "; ".join(classifier_licenses)
            pkg_info["license_source"] = "classifier"
        else:
            pkg_info["licenses"] = pkg_info["license"]
            pkg_info["license_source"] = "metadata"
            
        return pkg_info
        
    except importlib.metadata.PackageNotFoundError:
        return {
            "name": package_name,
            "version": "Not Installed",
            "license": UNKNOWN_LICENSE,
            "licenses": UNKNOWN_LICENSE,
            "author": "Unknown",
            "home_page": "Unknown",
            "license_source": "not_found",
            "error": f"Package '{package_name}' not found"
        }
    except Exception as e:
        return {
            "name": package_name,
            "version": "Unknown",
            "license": UNKNOWN_LICENSE,
            "licenses": UNKNOWN_LICENSE,
            "author": "Unknown",
            "home_page": "Unknown",
            "license_source": "error",
            "error": f"Error retrieving license info: {str(e)}"
        }


def classify_license(license_name: str) -> str:
    """Classify a license as permissive, copyleft, restrictive, or unknown"""
    if not license_name or license_name == UNKNOWN_LICENSE:
        return "Unknown"
    
    normalized_name = normalize_license_name(license_name)
    
    # Check each category - order matters (restrictive before copyleft)
    if any(perm in normalized_name for perm in PERMISSIVE_LICENSES):
        return "Permissive"
    elif any(restrictive in normalized_name for restrictive in RESTRICTIVE_LICENSES):
        return "Restrictive"
    elif any(copyleft in normalized_name for copyleft in COPYLEFT_LICENSES):
        return "Copyleft"
    else:
        return "Unknown"


def get_package_license_from_pypi(package_name: str, version: Optional[str] = None) -> Optional[str]:
    """Fetch license information from PyPI for a package"""
    try:
        # If version is specified, use the version-specific URL
        if version:
            url = f"https://pypi.org/pypi/{package_name}/{version}/json"
        else:
            url = f"https://pypi.org/pypi/{package_name}/json"
            
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            data = response.json()
            info = data.get('info', {})
            license_text = info.get('license', '')
            # Handle None values properly
            if license_text is not None and license_text != '' and license_text.upper() != 'UNKNOWN':
                return license_text
            
            # Try to get license from license_expression field
            license_expression = info.get('license_expression', '')
            if license_expression and license_expression.upper() != 'UNKNOWN':
                return license_expression
            
            # Try to get license from classifiers
            classifiers = info.get('classifiers', [])
            license_classifiers = [c for c in classifiers if c.startswith('License')]
            if license_classifiers:
                # Extract license name from classifier
                license_text = license_classifiers[0].replace('License :: ', '').replace('OSI Approved :: ', '')
                return license_text
            
            # If no license found, return a specific message
            return "License information not available in PyPI"
        elif response.status_code == 404:
            if version:
                return f"Package {package_name}=={version} Not Found in PyPI"
            else:
                return "Package Not Found in PyPI"
        else:
            return f"PyPI API Error: {response.status_code}"
    except requests.RequestException as e:
        return f"PyPI Request Error: {str(e)}"
    except Exception as e:
        return f"PyPI Error: {str(e)}"


def analyze_single_package(package_name: str, force_pypi: bool = False, version: Optional[str] = None) -> Dict[str, any]:
    """Analyze license for a single package and return detailed information"""
    try:
        # If force_pypi is True or a specific version is requested, skip local lookup and go directly to PyPI
        if force_pypi or version:
            pypi_license = get_package_license_from_pypi(package_name, version)
            # Create a basic package info structure
            pkg_info = {
                "name": package_name,
                "version": version if version else "Unknown",
                "license": pypi_license,
                "licenses": pypi_license,
                "author": "Unknown",
                "home_page": "Unknown",
                "license_source": "pypi",
            }
            
            # Try to get more detailed info from PyPI
            try:
                # If version is specified, use the version-specific URL
                if version:
                    url = f"https://pypi.org/pypi/{package_name}/{version}/json"
                else:
                    url = f"https://pypi.org/pypi/{package_name}/json"
                    
                response = requests.get(url, timeout=10)
                if response.status_code == 200:
                    data = response.json()
                    info = data.get('info', {})
                    pkg_info["version"] = info.get('version', version if version else 'Unknown')
                    pkg_info["author"] = info.get('author', 'Unknown')
                    pkg_info["home_page"] = info.get('home_page', 'Unknown')
            except:
                pass
        else:
            # Normal local lookup
            pkg_info = get_package_license_info(package_name)
            
            # If there was an error, try to fetch from PyPI as fallback
            if "error" in pkg_info and "not found" in pkg_info["error"].lower():
                # Try to fetch from PyPI when package not found locally
                pypi_license = get_package_license_from_pypi(package_name, version)
                if "not found" not in pypi_license.lower() and "error" not in pypi_license.lower():
                    # Create package info from PyPI data
                    pkg_info = {
                        "name": package_name,
                        "version": "Unknown",
                        "license": pypi_license,
                        "licenses": pypi_license,
                        "author": "Unknown",
                        "home_page": "Unknown",
                        "license_source": "pypi",
                    }
                    
                    # Try to get more detailed info from PyPI
                    try:
                        # If version is specified, use the version-specific URL
                        if version:
                            url = f"https://pypi.org/pypi/{package_name}/{version}/json"
                        else:
                            url = f"https://pypi.org/pypi/{package_name}/json"
                            
                        response = requests.get(url, timeout=10)
                        if response.status_code == 200:
                            data = response.json()
                            info = data.get('info', {})
                            pkg_info["version"] = info.get('version', version if version else 'Unknown')
                            pkg_info["author"] = info.get('author', 'Unknown')
                            pkg_info["home_page"] = info.get('home_page', 'Unknown')
                    except:
                        pass
            # If PyPI also fails, keep the original error
            
            # Try to fetch license from PyPI if not found locally and no error occurred
            if "error" not in pkg_info and (pkg_info["license_source"] == "not_found" or pkg_info["license_source"] == "error"):
                pypi_license = get_package_license_from_pypi(package_name, version)
                if pypi_license and "not found" not in pypi_license.lower() and "error" not in pypi_license.lower():
                    pkg_info["licenses"] = pypi_license
                    pkg_info["license_source"] = "pypi"
                
        # Classify the license
        license_classification = classify_license(pkg_info["licenses"])
        
        # Add classification to package info
        pkg_info["license_classification"] = license_classification
        
        # Check if license is potentially problematic
        is_problematic = license_classification in ["Copyleft", "Restrictive"]
        pkg_info["is_problematic"] = is_problematic
        
        return pkg_info
        
    except Exception as e:
        return {
            "name": package_name,
            "version": "Unknown",
            "license": UNKNOWN_LICENSE,
            "licenses": UNKNOWN_LICENSE,
            "author": "Unknown",
            "home_page": "Unknown",
            "license_source": "error",
            "license_classification": "Unknown",
            "is_problematic": False,
            "error": f"Error analyzing package: {str(e)}"
        }


def analyze_requirements_file(requirements_file: str) -> List[Dict[str, any]]:
    """Analyze licenses for all packages in a requirements file"""
    results = []
    
    try:
        with open(requirements_file, 'r', encoding='utf-8') as f:
            lines = f.readlines()
            
        for line in lines:
            line = line.strip()
            # Skip empty lines and comments
            if not line or line.startswith('#'):
                continue
                
            # Extract package name (handle version specifiers)
            package_name = re.split(r'[<>=!~]', line)[0].strip()
            
            if package_name:
                result = analyze_single_package(package_name)
                results.append(result)
                
    except FileNotFoundError:
        print(f"Error: Requirements file '{requirements_file}' not found.", file=sys.stderr)
        return []
    except Exception as e:
        print(f"Error reading requirements file: {e}", file=sys.stderr)
        return []
        
    return results


def get_license_summary(license_results: List[Dict[str, any]]) -> Dict[str, int]:
    """Generate a summary of license classifications"""
    summary = defaultdict(int)
    
    for result in license_results:
        classification = result.get("license_classification", "Unknown")
        summary[classification] += 1
        
    return dict(summary)


def get_problematic_licenses(license_results: List[Dict[str, any]]) -> List[Dict[str, any]]:
    """Get a list of packages with problematic licenses"""
    return [result for result in license_results if result.get("is_problematic", False)]


def format_license_results(license_results: List[Dict[str, any]]) -> str:
    """Format license analysis results as a table string"""
    if not license_results:
        return "No license information found."
    
    # Header
    output = "\n{:<30} {:<15} {:<25} {:<15} {:<15}\n".format(
        "Package", "Version", "License(s)", "Classification", "Problematic"
    )
    output += "-" * 100 + "\n"
    
    # Rows
    for result in license_results:
        name = result.get("name", "Unknown")[:29]  # Truncate if too long
        version = result.get("version", "Unknown")[:14]
        licenses = result.get("licenses", UNKNOWN_LICENSE)[:24]
        classification = result.get("license_classification", "Unknown")[:14]
        problematic = "Yes" if result.get("is_problematic", False) else "No"
        
        output += "{:<30} {:<15} {:<25} {:<15} {:<15}\n".format(
            name, version, licenses, classification, problematic
        )
        
        # Show error if present
        if "error" in result:
            output += f"  Error: {result['error']}\n"
    
    # Add summary
    summary = get_license_summary(license_results)
    output += "\nLicense Summary:\n"
    for category, count in summary.items():
        output += f"  {category}: {count}\n"
        
    # Show problematic licenses if any
    problematic = get_problematic_licenses(license_results)
    if problematic:
        output += "\n⚠️  Problematic Licenses (Copyleft/Restrictive):\n"
        for pkg in problematic:
            output += f"  - {pkg['name']} ({pkg['licenses']})\n"
    
    return output

# impact_analyzer.py

import json
import os
from .installed_packages import get_installed_version
from .config import config

def analyze_vulnerability_impact(lib, version, vuln_data):
    """Analyzes the impact of a vulnerability in the context of the project."""
    impact = {
        "lib": lib,
        "version": version,
        "is_installed": False,
        "installed_version": None,
        "severity": "UNKNOWN",
        "cvss_score": 0.0,
        "impact_level": "LOW",
        "recommendation": "MONITOR"
    }
    
    # Check if the library is installed
    try:
        installed_version = get_installed_version(lib)
        if installed_version:
            impact["is_installed"] = True
            impact["installed_version"] = installed_version
    except Exception as e:
        print(f"⚠️  Could not determine installed version for {lib}: {e}")
    
    # Extract severity and CVSS score
    if "severity" in vuln_data:
        severity_data = vuln_data["severity"]
        if isinstance(severity_data, dict):
            impact["severity"] = severity_data.get("type", "UNKNOWN")
            score = severity_data.get("score", 0.0)
            if isinstance(score, (int, float)):
                impact["cvss_score"] = float(score)
        elif isinstance(severity_data, str):
            impact["severity"] = severity_data
    
    # Determine impact level based on CVSS score
    cvss_score = impact["cvss_score"]
    if cvss_score >= 9.0:
        impact["impact_level"] = "CRITICAL"
        impact["recommendation"] = "IMMEDIATE_FIX"
    elif cvss_score >= 7.0:
        impact["impact_level"] = "HIGH"
        impact["recommendation"] = "URGENT_FIX"
    elif cvss_score >= 4.0:
        impact["impact_level"] = "MEDIUM"
        impact["recommendation"] = "PLANNED_FIX"
    elif cvss_score > 0.0:
        impact["impact_level"] = "LOW"
        impact["recommendation"] = "MONITOR"
    
    return impact

def analyze_project_vulnerabilities(vuln_results):
    """Analyzes the impact of all vulnerabilities found in the project."""
    impact_analysis = {
        "summary": {
            "total_vulnerabilities": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "installed_libs_affected": 0
        },
        "vulnerabilities": []
    }
    
    # Process vulnerability results
    for lib, data in vuln_results.items():
        # Handle different result formats
        sources = data.get("sources", {})
        if not sources:
            # Direct format from scanner.py
            vulns = data.get("vulnerabilities", [])
            for vuln in vulns:
                impact = analyze_vulnerability_impact(lib, data.get("version", "unknown"), vuln)
                impact_analysis["vulnerabilities"].append(impact)
                impact_analysis["summary"]["total_vulnerabilities"] += 1
                if impact["impact_level"] == "CRITICAL":
                    impact_analysis["summary"]["critical"] += 1
                elif impact["impact_level"] == "HIGH":
                    impact_analysis["summary"]["high"] += 1
                elif impact["impact_level"] == "MEDIUM":
                    impact_analysis["summary"]["medium"] += 1
                elif impact["impact_level"] == "LOW":
                    impact_analysis["summary"]["low"] += 1
                
                if impact["is_installed"]:
                    impact_analysis["summary"]["installed_libs_affected"] += 1
        else:
            # Format from vulnerability_scanner.py
            for source_name, source_data in sources.items():
                vulns = source_data.get("vulnerabilities", [])
                for vuln in vulns:
                    impact = analyze_vulnerability_impact(lib, data.get("version", "unknown"), vuln)
                    impact_analysis["vulnerabilities"].append(impact)
                    impact_analysis["summary"]["total_vulnerabilities"] += 1
                    if impact["impact_level"] == "CRITICAL":
                        impact_analysis["summary"]["critical"] += 1
                    elif impact["impact_level"] == "HIGH":
                        impact_analysis["summary"]["high"] += 1
                    elif impact["impact_level"] == "MEDIUM":
                        impact_analysis["summary"]["medium"] += 1
                    elif impact["impact_level"] == "LOW":
                        impact_analysis["summary"]["low"] += 1
                    
                    if impact["is_installed"]:
                        impact_analysis["summary"]["installed_libs_affected"] += 1
    
    return impact_analysis

def generate_impact_report(impact_analysis, output_file=None):
    """Generates a vulnerability impact report."""
    if output_file:
        # Save report to file
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(impact_analysis, f, indent=2, ensure_ascii=False)
        print(f"Impact report saved in: {output_file}")
    else:
        # Print summary to console
        summary = impact_analysis["summary"]
        print("\n=== Vulnerability Impact Analysis ===")
        print(f"Total vulnerabilities: {summary['total_vulnerabilities']}")
        print(f"Critical vulnerabilities: {summary['critical']}")
        print(f"High-impact vulnerabilities: {summary['high']}")
        print(f"Medium impact vulnerabilities: {summary['medium']}")
        print(f"Low-impact vulnerabilities: {summary['low']}")
        print(f"Affected installed libraries: {summary['installed_libs_affected']}")
        
        # Show details of critical vulnerabilities
        critical_vulns = [v for v in impact_analysis["vulnerabilities"] if v["impact_level"] == "CRITICAL"]
        if critical_vulns:
            print("\n⚠️  CRITICAL VULNERABILITIES DETECTED:")
            for vuln in critical_vulns:
                print(f"  - {vuln['lib']} v{vuln['version']} (CVSS: {vuln['cvss_score']})")
                if vuln["is_installed"]:
                    print(f"    📦 Installed library: v{vuln['installed_version']}")
                print(f"    📋 Recommendation: {vuln['recommendation']}")

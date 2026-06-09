"""Scan execution logic wrapping core scanners."""

import tempfile
import os
from datetime import datetime
from typing import Any, Dict, List

from web.extensions import db
from web.models.scan import Scan, ScanResult


def _normalize_severity(severity_value) -> str:
    """Normalize severity to a standard string (critical/high/medium/low/unknown)."""
    if severity_value is None:
        return "unknown"

    # Handle dict with score
    if isinstance(severity_value, dict):
        score = severity_value.get("score")
        if isinstance(score, str):
            score_lower = score.lower()
            if score_lower in ("critical", "high", "medium", "low"):
                return score_lower
            # Try numeric conversion
            try:
                score = float(score)
            except (ValueError, TypeError):
                return score_lower if score_lower else "unknown"
        if isinstance(score, (int, float)):
            if score >= 9.0:
                return "critical"
            elif score >= 7.0:
                return "high"
            elif score >= 4.0:
                return "medium"
            elif score > 0:
                return "low"
            return "unknown"
        return "unknown"

    # Handle list (OSV format)
    if isinstance(severity_value, list):
        for item in severity_value:
            if isinstance(item, dict):
                score = item.get("score")
                if score:
                    return _normalize_severity({"score": score})
        return "unknown"

    # Handle plain string
    if isinstance(severity_value, str):
        lower = severity_value.lower()
        if lower in ("critical", "high", "medium", "low"):
            return lower
        try:
            return _normalize_severity({"score": float(lower)})
        except (ValueError, TypeError):
            return "unknown"

    return "unknown"


def _extract_cvss_score(severity_value) -> float | None:
    """Extract numeric CVSS score from severity data."""
    if isinstance(severity_value, dict):
        score = severity_value.get("score")
        if isinstance(score, (int, float)):
            return float(score)
        if isinstance(score, str):
            try:
                return float(score)
            except (ValueError, TypeError):
                return None
    if isinstance(severity_value, list):
        for item in severity_value:
            if isinstance(item, dict):
                score = item.get("score")
                if score:
                    try:
                        return float(score)
                    except (ValueError, TypeError):
                        pass
    return None


def execute_single_scan(scan: Scan, package_name: str, package_version: str | None = None) -> Scan:
    """Execute a vulnerability scan for a single package.

    Wraps core/vulnerability_scanner.scan_multiple_libraries.
    """
    from core.vulnerability_scanner import scan_multiple_libraries

    scan.status = "running"
    scan.started_at = datetime.utcnow()
    db.session.commit()

    try:
        if package_version:
            identifier = f"{package_name}=={package_version}"
        else:
            identifier = package_name

        results = scan_multiple_libraries([identifier])

        _store_scan_results(scan, results)

        scan.status = "completed"
        scan.completed_at = datetime.utcnow()
        scan.total_packages = 1
        _update_severity_counts(scan)
        db.session.commit()

    except Exception as e:
        scan.status = "failed"
        scan.completed_at = datetime.utcnow()
        db.session.commit()
        raise

    return scan


def execute_requirements_scan(scan: Scan, requirements_content: str) -> Scan:
    """Execute a vulnerability scan from requirements.txt content.

    Wraps core/scanner.scan_from_requirements.
    """
    from core.scanner import scan_from_requirements

    scan.status = "running"
    scan.started_at = datetime.utcnow()
    db.session.commit()

    try:
        # Write requirements to a temporary file
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False
        ) as f:
            f.write(requirements_content)
            temp_file = f.name

        try:
            results = scan_from_requirements(temp_file)
            # scan_from_requirements returns {lib: {version, vulnerabilities}} (OSV only)
            # Convert to the multi-source format used by scan_multiple_libraries
            multi_source_results = {}
            for lib, data in results.items():
                multi_source_results[lib] = {
                    "lib": lib,
                    "version": data.get("version", "unknown"),
                    "sources": {
                        "osv": data
                    },
                }
            _store_scan_results(scan, multi_source_results)
        finally:
            os.unlink(temp_file)

        scan.status = "completed"
        scan.completed_at = datetime.utcnow()
        scan.total_packages = len(results) if results else 0
        _update_severity_counts(scan)
        db.session.commit()

    except Exception as e:
        scan.status = "failed"
        scan.completed_at = datetime.utcnow()
        db.session.commit()
        raise

    return scan


def _store_scan_results(scan: Scan, results: Dict[str, Dict[str, Any]]) -> None:
    """Parse multi-source scan results and store individual findings."""
    for lib_name, lib_data in results.items():
        version = lib_data.get("version", "unknown")
        sources = lib_data.get("sources", {})

        for source_name, source_data in sources.items():
            if "error" in source_data:
                continue

            vulns = source_data.get("vulnerabilities", [])
            for vuln in vulns:
                severity_raw = vuln.get("severity")
                severity = _normalize_severity(severity_raw)
                cvss = _extract_cvss_score(severity_raw)

                result = ScanResult(
                    scan_id=scan.id,
                    package_name=lib_name,
                    package_version=version,
                    source=source_name,
                    vuln_id=vuln.get("id") or vuln.get("title", "unknown"),
                    severity=severity,
                    cvss_score=cvss,
                    summary=vuln.get("summary") or vuln.get("description", ""),
                    details=vuln,
                )
                db.session.add(result)

    db.session.flush()


def _update_severity_counts(scan: Scan) -> None:
    """Calculate and update severity counts on a scan from its results."""
    results = ScanResult.query.filter_by(scan_id=scan.id).all()

    critical = sum(1 for r in results if r.severity == "critical")
    high = sum(1 for r in results if r.severity == "high")
    medium = sum(1 for r in results if r.severity == "medium")
    low = sum(1 for r in results if r.severity == "low")

    scan.critical_count = critical
    scan.high_count = high
    scan.medium_count = medium
    scan.low_count = low
    scan.total_vulnerabilities = len(results)

"""Scan execution logic wrapping core scanners."""

import tempfile
import os
from datetime import datetime
from typing import Any, Dict, List

from web.extensions import db
from web.models.scan import Scan, ScanResult
from core.scan_contract import coverage_status, flatten_results, result_coverage
from core.severity import normalize_severity as _normalize_severity, extract_cvss_score as _extract_cvss_score


def _coverage_for_scan(scan, results):
    coverage = result_coverage(results)
    status = coverage_status(coverage)
    if scan.sbom and scan.sbom.skipped:
        coverage.append({
            "package_name": "SBOM inventory", "package_version": None, "source": "sbom",
            "status": "partial", "error": f"{scan.sbom.skipped} components could not be analyzed.",
            "recorded_at": datetime.utcnow().isoformat() + "Z",
        })
        if status == "completed":
            status = "partial"
    return coverage, status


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

        scan.coverage, scan.status = _coverage_for_scan(scan, results)
        scan.completed_at = datetime.utcnow()
        scan.total_packages = len(results)
        _update_severity_counts(scan)
        db.session.commit()

    except Exception:
        db.session.rollback()
        scan.status = "failed"
        scan.coverage = [{
            "package_name": package_name, "package_version": package_version,
            "source": "execution", "status": "failed", "error": "Scan execution failed.",
            "recorded_at": datetime.utcnow().isoformat() + "Z",
        }]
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
            _store_scan_results(scan, results)
        finally:
            os.unlink(temp_file)

        scan.coverage, scan.status = _coverage_for_scan(scan, results)
        scan.completed_at = datetime.utcnow()
        scan.total_packages = len(results) if results else 0
        _update_severity_counts(scan)
        db.session.commit()

    except Exception:
        db.session.rollback()
        scan.status = "failed"
        scan.coverage = [{
            "package_name": None, "package_version": None,
            "source": "execution", "status": "failed", "error": "Scan execution failed.",
            "recorded_at": datetime.utcnow().isoformat() + "Z",
        }]
        scan.completed_at = datetime.utcnow()
        db.session.commit()
        raise

    return scan


def execute_composer_scan(scan: Scan, snapshot: str) -> Scan:
    """Scan a sanitized Composer lock snapshot."""
    from core.composer import parse_composer_lock
    from core.scanner import scan_composer_packages

    return _execute_inventory_scan(
        scan, lambda: scan_composer_packages(parse_composer_lock(snapshot.encode("utf-8")))
    )


def execute_sbom_scan(scan: Scan, snapshot: str) -> Scan:
    from web.scans.sbom import scan_sbom_inventory

    return _execute_inventory_scan(scan, lambda: scan_sbom_inventory(snapshot))


def _execute_inventory_scan(scan, compute):
    scan.status = "running"
    scan.started_at = datetime.utcnow()
    db.session.commit()
    try:
        results = compute()
        _store_scan_results(scan, results)
        scan.coverage, scan.status = _coverage_for_scan(scan, results)
        scan.completed_at = datetime.utcnow()
        scan.total_packages = len(results)
        _update_severity_counts(scan)
        db.session.commit()
    except Exception:
        db.session.rollback()
        scan.status = "failed"
        scan.coverage = [{
            "package_name": None, "package_version": None,
            "source": "execution", "status": "failed", "error": "Scan execution failed.",
            "recorded_at": datetime.utcnow().isoformat() + "Z",
        }]
        scan.completed_at = datetime.utcnow()
        db.session.commit()
        raise
    return scan


def _store_scan_results(scan: Scan, results: Dict[str, Dict[str, Any]]) -> None:
    """Parse multi-source scan results and store individual findings."""
    for lib_name, lib_data in flatten_results(results).items():
        version = lib_data.get("version", "unknown")
        for vuln in lib_data["vulnerabilities"]:
            severity_raw = vuln.get("severity")
            result = ScanResult(
                scan_id=scan.id,
                package_name=lib_name,
                package_version=version,
                source=vuln["source"],
                vuln_id=vuln.get("id") or vuln.get("title", "unknown"),
                severity=_normalize_severity(severity_raw),
                cvss_score=_extract_cvss_score(severity_raw),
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

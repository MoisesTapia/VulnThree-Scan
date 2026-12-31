"""Adapters and completeness tracking for vulnerability scan results."""

from datetime import datetime, timezone


def normalize_results(results):
    """Adapt single-source and multi-source results to one per-package shape."""
    normalized = {}
    for package, data in results.items():
        sources = data.get("sources")
        if sources is None:
            sources = {"osv": data}
        elif not isinstance(sources, dict):
            sources = {"unknown": {"error": "Source results have an invalid format."}}
        normalized[package] = {
            "version": data.get("version", "unknown"),
            "sources": sources,
        }
        for field in ("ecosystem", "scope"):
            if field in data:
                normalized[package][field] = data[field]
    return normalized


def result_coverage(results):
    """Record which sources produced usable results for each package."""
    recorded_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    coverage = []
    for package, data in normalize_results(results).items():
        sources = data["sources"]
        if not sources:
            coverage.append({
                "package_name": package, "package_version": data["version"],
                "source": "unknown", "status": "failed",
                "error": "No source results were recorded.", "recorded_at": recorded_at,
            })
        for source, source_data in sources.items():
            if not isinstance(source_data, dict):
                status = "failed"
                error = "Source returned an invalid response."
            elif "error" in source_data:
                status = "failed"
                error = str(source_data["error"] or "Source failed.")
            elif not isinstance(source_data.get("vulnerabilities"), list):
                status = "failed"
                error = "Source returned an invalid response."
            elif source_data.get("coverage_status") in ("partial", "failed", "skipped"):
                status = source_data["coverage_status"]
                error = str(source_data.get("coverage_error") or "Source coverage is not verified.")
            elif any(not isinstance(item, dict) for item in source_data["vulnerabilities"]):
                status = "partial" if any(isinstance(item, dict) for item in source_data["vulnerabilities"]) else "failed"
                error = "Source returned one or more invalid findings."
            else:
                status = "success"
                error = None
            entry = {
                "package_name": package, "package_version": data["version"],
                "source": source, "status": status, "error": error,
                "recorded_at": recorded_at,
            }
            for field in ("ecosystem", "scope"):
                if field in data:
                    entry[field] = data[field]
            coverage.append(entry)
    return coverage


def coverage_status(coverage):
    """Return completed only when every recorded source succeeded."""
    if not coverage:
        return "failed"
    if all(item.get("status") == "success" for item in coverage):
        return "completed"
    return "partial" if any(item.get("status") in ("success", "partial") for item in coverage) else "failed"


def flatten_results(results):
    """Adapt normalized results to formatters that consume flat vulnerabilities."""
    flattened = {}
    normalized = normalize_results(results)
    coverage = result_coverage(normalized)
    for package, data in normalized.items():
        vulnerabilities = []
        for source, source_data in data["sources"].items():
            if isinstance(source_data, dict) and isinstance(source_data.get("vulnerabilities"), list):
                for vuln in source_data["vulnerabilities"]:
                    if isinstance(vuln, dict):
                        vulnerabilities.append({**vuln, "source": source})
        package_coverage = [item for item in coverage if item["package_name"] == package]
        flattened[package] = {
            "version": data["version"],
            "vulnerabilities": vulnerabilities,
            "sources": data["sources"],
            "status": coverage_status(package_coverage),
            "coverage": package_coverage,
        }
        for field in ("ecosystem", "scope"):
            if field in data:
                flattened[package][field] = data[field]
    return flattened

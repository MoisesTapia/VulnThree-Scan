"""Compare exact PyPI package versions using OSV findings."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import requests
from packaging.utils import InvalidSdistFilename, InvalidWheelFilename, canonicalize_name, parse_sdist_filename, parse_wheel_filename
from packaging.version import Version

from core.requirements import parse_pinned_requirements
from core.scan_contract import result_coverage
from core.scanner import osv_vuln_check


def _validate_package_version(package, version):
    if not isinstance(package, str) or not isinstance(version, str) or "\n" in package or "\n" in version:
        raise ValueError("Package and version must be single-line text.")
    parsed = parse_pinned_requirements(f"{package}=={version}")
    if len(parsed) != 1:
        raise ValueError("Exactly one package and version are required.")
    return parsed[0]


def latest_pypi_versions(package, current_version, limit=5):
    """Return up to five recent stable releases newer than the current version."""
    package, current_version = _validate_package_version(package, current_version)
    if limit < 1 or limit > 5:
        raise ValueError("The number of candidate versions must be between 1 and 5.")
    url = f"https://pypi.org/simple/{canonicalize_name(package)}/"
    response = requests.get(
        url, headers={"Accept": "application/vnd.pypi.simple.v1+json"},
        timeout=(5, 15), stream=True, allow_redirects=False,
    )
    try:
        response.raise_for_status()
        if response.status_code != 200:
            raise ValueError("PyPI returned an unexpected response.")
        chunks = []
        size = 0
        for chunk in response.iter_content(chunk_size=65536):
            size += len(chunk)
            if size > 10 * 1024 * 1024:
                raise ValueError("PyPI's package index is too large to inspect.")
            chunks.append(chunk)
        data = json.loads(b"".join(chunks))
    finally:
        response.close()
    if not isinstance(data, dict) or not isinstance(data.get("files"), list):
        raise ValueError("PyPI returned an unrecognized package index.")

    versions = set()
    for item in data["files"]:
        if not isinstance(item, dict) or not isinstance(item.get("filename"), str):
            raise ValueError("PyPI returned an invalid distribution entry.")
        if item.get("yanked", False) is not False and item.get("yanked") is not None:
            continue
        filename = item["filename"]
        try:
            if filename.endswith(".whl"):
                name, version, _, _ = parse_wheel_filename(filename)
            else:
                name, version = parse_sdist_filename(filename)
        except (InvalidSdistFilename, InvalidWheelFilename):
            continue
        if canonicalize_name(name) != canonicalize_name(package):
            raise ValueError("PyPI returned a distribution for another package.")
        if version > Version(current_version) and not version.is_prerelease and not version.is_devrelease:
            versions.add(version)
    return [str(version) for version in sorted(versions, reverse=True)[:limit]]


def compare_versions(package, current_version, target_versions):
    """Compare OSV IDs; absence is indeterminate when either source is incomplete."""
    package, current_version = _validate_package_version(package, current_version)
    if not isinstance(target_versions, list) or not 1 <= len(target_versions) <= 5:
        raise ValueError("Provide between one and five target versions.")
    versions = [current_version]
    for version in target_versions:
        _, target = _validate_package_version(package, version)
        if all(Version(target) != Version(existing) for existing in versions):
            versions.append(target)
    if len(versions) == 1:
        raise ValueError("The target version must differ from the current version.")

    with ThreadPoolExecutor(max_workers=3) as executor:
        responses = list(executor.map(lambda version: osv_vuln_check(package, version), versions))

    results = []
    for version, response in zip(versions, responses):
        if not isinstance(response, dict):
            response = {"error": "OSV returned an invalid response."}
        coverage = result_coverage({package: response})[0]
        vulnerabilities = response.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            vulnerabilities = []
        findings = {
            item["id"]: item for item in vulnerabilities
            if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"]
        }
        if any(not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]
               for item in vulnerabilities):
            coverage["status"] = "partial" if findings else "failed"
            coverage["error"] = "OSV returned one or more findings without a valid ID."
        results.append({
            "version": version,
            "status": coverage["status"],
            "error": coverage["error"],
            "findings": findings,
            "count": len(findings),
        })
    baseline = results[0]
    for candidate in results[1:]:
        current_ids, target_ids = set(baseline["findings"]), set(candidate["findings"])
        candidate["shared"] = sorted(current_ids & target_ids)
        if baseline["status"] == candidate["status"] == "success":
            candidate["new"] = sorted(target_ids - current_ids)
            candidate["absent"] = sorted(current_ids - target_ids)
        else:
            candidate["new"] = None
            candidate["absent"] = None
    complete = all(result["status"] == "success" for result in results)
    recommended = None
    if complete:
        candidates = sorted(results[1:], key=lambda item: Version(item["version"]), reverse=True)
        recommended = min(candidates, key=lambda item: item["count"])["version"]
    return {
        "package": package,
        "current": baseline,
        "candidates": results[1:],
        "recommended": recommended,
        "complete": complete,
        "checked_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": "OSV",
    }

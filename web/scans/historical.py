"""Conservative comparison of scans with matching package and source scopes."""

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from core.requirements import parse_pinned_requirements


def scan_scope(scan):
    """Return verified package versions and coverage, or None for unknown scope."""
    if scan.status not in ("completed", "partial", "failed") or not scan.coverage:
        return None
    try:
        versions = {canonicalize_name(name): Version(version)
                    for name, version in parse_pinned_requirements(scan.packages_input)}
    except (ValueError, TypeError):
        return None
    sources = {name: {} for name in versions}
    for entry in scan.coverage:
        if not isinstance(entry, dict):
            return None
        name, version, source, status = (entry.get("package_name"), entry.get("package_version"),
                                         entry.get("source"), entry.get("status"))
        if (not all(isinstance(value, str) and value for value in (name, version, source))
                or status not in ("success", "partial", "failed", "skipped")):
            return None
        name = canonicalize_name(name)
        try:
            if name not in versions or Version(version) != versions[name] or source in sources[name]:
                return None
        except InvalidVersion:
            return None
        sources[name][source] = status
    if any(not items for items in sources.values()):
        return None
    return versions, sources


def compare_scans(previous, current, previous_scope, current_scope):
    """Compare source-specific findings; absence is uncertain with incomplete coverage."""
    previous_versions, previous_sources = previous_scope
    current_versions, current_sources = current_scope
    if set(previous_versions) != set(current_versions):
        return None
    if any(set(previous_sources[name]) != set(current_sources[name]) for name in current_versions):
        return None

    complete = (previous.status == current.status == "completed"
                and all(status == "success" for sources in previous_sources.values() for status in sources.values())
                and all(status == "success" for sources in current_sources.values() for status in sources.values()))
    findings = []
    for scan, versions, sources in ((previous, previous_versions, previous_sources),
                                    (current, current_versions, current_sources)):
        items = {}
        for result in scan.results:
            if not all(isinstance(value, str) and value for value in (
                    result.package_name, result.package_version, result.source, result.vuln_id)):
                complete = False
                continue
            name = canonicalize_name(result.package_name)
            try:
                valid = (name in versions and Version(result.package_version) == versions[name]
                         and result.source in sources[name])
            except InvalidVersion:
                valid = False
            if not valid:
                complete = False
                continue
            key = (name, result.source, result.vuln_id)
            items[key] = result
        findings.append(items)

    old, new = findings
    rows = []
    for key in sorted(old.keys() | new.keys()):
        before, after = old.get(key), new.get(key)
        state = "both" if before and after else (
            "new" if after and complete else "not_observed" if before and complete else "indeterminate"
        )
        rows.append({
            "package": key[0], "source": key[1], "vuln_id": key[2], "state": state,
            "previous_version": str(previous_versions[key[0]]),
            "current_version": str(current_versions[key[0]]),
            "severity": (after or before).severity,
        })
    return {
        "complete": complete,
        "rows": rows,
        "counts": {state: sum(row["state"] == state for row in rows)
                   for state in ("new", "both", "not_observed", "indeterminate")},
    }

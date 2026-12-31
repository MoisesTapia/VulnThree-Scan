"""Conservative comparison of scans with matching package and source scopes."""

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from core.requirements import parse_pinned_requirements


HISTORY_SCAN_LIMIT = 100


def _coverage_key(entry):
    if not isinstance(entry, dict):
        return None
    name, source = entry.get("package_name"), entry.get("source")
    ecosystem = entry.get("ecosystem", "pypi")
    if not isinstance(name, str) or not name or not isinstance(source, str) or not source:
        return None
    if ecosystem == "pypi":
        name = canonicalize_name(name)
    elif ecosystem != "composer":
        return None
    return ecosystem, name, source


def _version_matches(ecosystem, left, right):
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    if ecosystem == "composer":
        return left == right
    try:
        return Version(left) == Version(right)
    except InvalidVersion:
        return False


def _finding_identity(result, coverage):
    if not isinstance(result.vuln_id, str) or result.vuln_id.strip().lower() in ("", "unknown", "n/a"):
        return None
    for entry in coverage:
        key = _coverage_key(entry)
        if (key and key[2] == result.source and entry.get("status") in ("success", "partial")
                and isinstance(result.package_name, str)
                and (canonicalize_name(result.package_name) if key[0] == "pypi"
                     else result.package_name) == key[1]
                and _version_matches(key[0], entry.get("package_version"), result.package_version)):
            return (*key, result.vuln_id)
    return None


def finding_reminders(scan, results):
    """Find earlier consecutive comparable observations, bounded to recent project scans."""
    from sqlalchemy import and_, or_
    from web.models.scan import Scan, ScanResult

    if not scan.project_id or scan.scan_type == "monitoring" or not scan.created_at:
        return {}
    coverage = scan.coverage if isinstance(scan.coverage, list) else []
    identities = {result.id: _finding_identity(result, coverage) for result in results}
    identities = {result_id: key for result_id, key in identities.items() if key}
    if not identities:
        return {}
    scans = (Scan.query.with_entities(Scan.id, Scan.status, Scan.coverage)
             .filter(Scan.project_id == scan.project_id, Scan.scan_type != "monitoring",
                     Scan.status.in_(("completed", "partial", "failed")),
                     or_(Scan.created_at < scan.created_at,
                         and_(Scan.created_at == scan.created_at, Scan.id < scan.id)))
             .order_by(Scan.created_at.desc(), Scan.id.desc()).limit(HISTORY_SCAN_LIMIT).all())
    if not scans:
        return {}
    coverage_by_scan = {previous.id: previous.coverage for previous in scans}
    findings_by_scan = {}
    previous_results = (ScanResult.query.filter(
        ScanResult.scan_id.in_(coverage_by_scan),
        ScanResult.source.in_({key[2] for key in identities.values()}),
        ScanResult.vuln_id.in_({key[3] for key in identities.values()}),
    ).yield_per(500))
    for result in previous_results:
        previous_coverage = coverage_by_scan[result.scan_id]
        if not isinstance(previous_coverage, list):
            continue
        key = _finding_identity(result, previous_coverage)
        if key:
            findings_by_scan.setdefault(result.scan_id, set()).add(key)

    active = set(identities.values())
    earliest = {}
    for previous in scans:
        if not active:
            break
        if not isinstance(previous.coverage, list) or not previous.coverage:
            break
        scope = {_coverage_key(entry) for entry in previous.coverage}
        observed = findings_by_scan.get(previous.id, set())
        for key in tuple(active):
            if key[:3] not in scope:
                if previous.status == "failed":
                    active.remove(key)
                continue
            if key in observed:
                earliest[key] = previous.id
            else:
                active.remove(key)
    return {result_id: earliest[key] for result_id, key in identities.items() if key in earliest}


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

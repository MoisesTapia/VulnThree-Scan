"""Render bounded dependency relationships supplied by a lockfile or SBOM."""

import json

from packaging.utils import canonicalize_name
from sqlalchemy import func

from core.composer import composer_dependencies, parse_composer_lock
from web.models.scan import ScanResult


MAX_RENDERED_NODES = 200
MAX_TREE_DEPTH = 25
MAX_FINDINGS_PER_NODE = 10


def inventory_graph(scan):
    if scan.sbom_id:
        inventory = scan.sbom
        if not inventory or inventory.project_id != scan.project_id:
            raise ValueError("This scan's inventory is unavailable.")
        components = inventory.components
        if not isinstance(components, list) or not any("dependency_indices" in c for c in components):
            raise ValueError("This inventory has no saved dependency relationships; upload it again if available.")
        nodes = [{
            "name": item["name"], "version": item.get("version"), "ecosystem": item["ecosystem"],
            "dependencies": item.get("dependency_indices", []),
            "unresolved": item.get("unresolved_dependencies", 0), "scope": item.get("scope"),
        } for item in components]
        return nodes, "SBOM relationships"
    if scan.scan_type not in ("composer", "push") or not scan.packages_input:
        raise ValueError("This scan does not contain a dependency graph.")
    try:
        data = json.loads(scan.packages_input)
    except (ValueError, RecursionError) as exc:
        raise ValueError("This scan does not contain a Composer dependency graph.") from exc
    if not isinstance(data, dict) or "_vulnthree_dependencies" not in data:
        raise ValueError("This scan has no saved dependency relationships; scan the lockfile again.")
    raw = scan.packages_input.encode("utf-8")
    packages = parse_composer_lock(raw)
    graph = composer_dependencies(raw)
    indexes = {package["name"]: index for index, package in enumerate(packages)}
    nodes = []
    for package in packages:
        dependencies = graph[package["name"]]
        nodes.append({
            "name": package["name"], "version": package["version"], "ecosystem": "composer",
            "scope": package["scope"], "dependencies": [indexes[name] for name in dependencies if name in indexes],
            "unresolved": sum(name not in indexes for name in dependencies),
        })
    return nodes, "Composer declared package requirements"


def build_tree(scan, nodes, root_index):
    if not 0 <= root_index < len(nodes):
        raise ValueError("The selected package is not present in this inventory.")

    def key(name, version, ecosystem):
        return (name if ecosystem == "composer" else canonicalize_name(name), version, ecosystem)

    coverage = {}
    for entry in scan.coverage or []:
        if not isinstance(entry, dict):
            continue
        name, version = entry.get("package_name"), entry.get("package_version")
        ecosystem = entry.get("ecosystem", "pypi")
        if isinstance(name, str) and isinstance(version, str) and ecosystem in ("pypi", "composer"):
            coverage.setdefault(key(name, version, ecosystem), []).append(
                f'{entry.get("source", "unknown")}: {entry.get("status", "unknown")}'
            )
    counts = {}
    grouped = (ScanResult.query.with_entities(ScanResult.package_name, ScanResult.package_version,
                                             func.count(ScanResult.id))
               .filter_by(scan_id=scan.id)
               .group_by(ScanResult.package_name, ScanResult.package_version))
    for name, version, count in grouped:
        ecosystem = "composer" if "/" in name else "pypi"
        counts[key(name, version, ecosystem)] = count
    identities = {key(item["name"], item["version"], item["ecosystem"]) for item in nodes}
    findings = {}
    rows = (ScanResult.query.with_entities(ScanResult.package_name, ScanResult.package_version,
                                           ScanResult.vuln_id, ScanResult.severity, ScanResult.source)
            .filter_by(scan_id=scan.id).order_by(ScanResult.id).yield_per(500))
    for name, version, vuln_id, severity, source in rows:
        identity = key(name, version, "composer" if "/" in name else "pypi")
        if identity in identities:
            bucket = findings.setdefault(identity, [])
            if len(bucket) < MAX_FINDINGS_PER_NODE:
                bucket.append({"id": vuln_id, "severity": severity, "source": source})
    seen = set()
    remaining = [MAX_RENDERED_NODES]

    def visit(index, path, depth):
        item = nodes[index]
        identity = key(item["name"], item["version"], item["ecosystem"])
        node = {**item, "count": counts.get(identity, 0), "findings": findings.get(identity, []),
                "coverage": coverage.get(identity, []),
                "children": [], "note": None}
        remaining[0] -= 1
        if index in path:
            node["note"] = "Cycle; not expanded."
        elif index in seen:
            node["note"] = "Already expanded elsewhere."
        elif depth >= MAX_TREE_DEPTH:
            node["note"] = "Depth limit reached."
        else:
            seen.add(index)
            for child in item["dependencies"]:
                if remaining[0] <= 0:
                    node["note"] = "Tree truncated at 200 displayed nodes."
                    break
                if not isinstance(child, int) or isinstance(child, bool) or not 0 <= child < len(nodes):
                    node["unresolved"] += 1
                    continue
                node["children"].append(visit(child, path | {index}, depth + 1))
        return node

    return visit(root_index, set(), 0)

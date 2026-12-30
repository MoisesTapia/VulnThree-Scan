"""Conservative NVD CPE lookup and candidate-version evidence."""

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from .http_client import request


NVD_API = "https://services.nvd.nist.gov/rest/json"


def _parts(cpe):
    if not isinstance(cpe, str) or "\\" in cpe:
        return None
    fields = cpe.split(":")
    if len(fields) != 13 or fields[:2] != ["cpe", "2.3"]:
        return None
    return fields


def map_package_to_cpe(package_name):
    """Return a unique matching product CPE, without claiming PyPI identity."""
    response = request("get", f"{NVD_API}/cpes/2.0", params={
        "keywordSearch": package_name, "resultsPerPage": 2000,
    })
    response.raise_for_status()
    data = response.json()
    if not isinstance(data, dict) or not isinstance(data.get("products"), list):
        raise ValueError("NVD returned an unrecognized CPE response.")
    if not isinstance(data.get("totalResults"), int) or data["totalResults"] > len(data["products"]):
        return None
    products = set()
    for item in data["products"]:
        cpe = item.get("cpe", {}) if isinstance(item, dict) else {}
        fields = _parts(cpe.get("cpeName")) if isinstance(cpe, dict) else None
        if fields and fields[2] == "a" and canonicalize_name(fields[4]) == canonicalize_name(package_name):
            products.add((fields[2], fields[3], fields[4]))
    if len(products) != 1:
        return None
    part, vendor, product = products.pop()
    return f"cpe:2.3:{part}:{vendor}:{product}:*:*:*:*:*:*:*:*"


def search_cve_by_cpe(cpe_name, api_key=None):
    headers = {"apiKey": api_key} if api_key else {}
    response = request("get", f"{NVD_API}/cves/2.0", headers=headers, params={
        "cpeName": cpe_name, "resultsPerPage": 100, "noRejected": "",
    })
    response.raise_for_status()
    return response.json()


def version_range_evidence(cve, cpe_name, version):
    """Report leaf range matches, not overall applicability of an NVD expression."""
    selected = _parts(cpe_name)
    if not selected:
        return []
    try:
        requested = Version(version)
    except InvalidVersion:
        return []
    evidence = []

    def visit(node):
        if not isinstance(node, dict):
            return
        matches = node.get("cpeMatch")
        for match in matches if isinstance(matches, list) else []:
            if not isinstance(match, dict) or match.get("vulnerable") is not True:
                continue
            criteria = _parts(match.get("criteria"))
            if not criteria or criteria[2:5] != selected[2:5]:
                continue
            outcome = None
            try:
                specified = criteria[5]
                outcome = None if specified == "-" else specified == "*" or Version(specified) == requested
                for field, operator in (
                    ("versionStartIncluding", lambda x: requested >= x),
                    ("versionStartExcluding", lambda x: requested > x),
                    ("versionEndIncluding", lambda x: requested <= x),
                    ("versionEndExcluding", lambda x: requested < x),
                ):
                    if field in match and outcome is not None:
                        outcome = outcome and operator(Version(match[field]))
            except (InvalidVersion, TypeError):
                outcome = None
            evidence.append({
                "criteria": match["criteria"],
                "range_match": outcome,
                "bounds": {key: match[key] for key in (
                    "versionStartIncluding", "versionStartExcluding",
                    "versionEndIncluding", "versionEndExcluding",
                ) if key in match},
            })
        children = node.get("children")
        for child in children if isinstance(children, list) else []:
            visit(child)

    configurations = cve.get("configurations")
    if not isinstance(configurations, list):
        return evidence
    for configuration in configurations:
        if isinstance(configuration, dict):
            nodes = configuration.get("nodes")
            for node in nodes if isinstance(nodes, list) else []:
                visit(node)
    return evidence

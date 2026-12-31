"""Extract bounded PyPI and Composer inventories from supported SBOM serializations."""

import json
from collections import defaultdict
from dataclasses import dataclass
from xml.etree.ElementTree import ParseError

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException
from packageurl import PackageURL
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from core.requirements import parse_pinned_requirements
from core.composer import valid_composer_identity


MAX_SBOM_BYTES = 2 * 1024 * 1024
MAX_COMPONENTS = 500
MAX_RELATIONSHIPS = 10000
CYCLONEDX_VERSIONS = {"1.4", "1.5", "1.6"}
SPDX_VERSIONS = {"SPDX-2.2", "SPDX-2.3"}


@dataclass(frozen=True)
class ParsedSBOM:
    format: str
    version: str
    components: list
    requirements: str
    skipped: int


def _unique_json(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError("Duplicate JSON fields are not supported.")
        data[key] = value
    return data


def _json_document(raw):
    try:
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_json)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Invalid SBOM JSON.") from exc
    if not isinstance(data, dict):
        raise ValueError("The SBOM must be a JSON object.")
    return data


def _cdx_components(components, result):
    if not isinstance(components, list):
        raise ValueError("Invalid CycloneDX components.")
    for component in components:
        if not isinstance(component, dict):
            raise ValueError("Invalid CycloneDX component.")
        result.append((component.get("name"), component.get("version"), [component.get("purl")]))
        if len(result) > MAX_COMPONENTS:
            raise ValueError("SBOM contains too many components.")
        if "components" in component:
            _cdx_components(component["components"], result)


def _cyclonedx_json(raw):
    data = _json_document(raw)
    version = data.get("specVersion")
    if data.get("bomFormat") != "CycloneDX" or version not in CYCLONEDX_VERSIONS:
        raise ValueError("Expected CycloneDX JSON version 1.4, 1.5 or 1.6.")
    entries = []
    metadata = data.get("metadata", {})
    if not isinstance(metadata, dict):
        raise ValueError("Invalid CycloneDX metadata.")
    if metadata.get("component") is not None:
        _cdx_components([metadata["component"]], entries)
    _cdx_components(data.get("components", []), entries)
    services = data.get("services", [])
    if not isinstance(services, list):
        raise ValueError("Invalid CycloneDX services.")
    for _ in services:
        entries.append(("Service", None, []))
    compositions = data.get("compositions", [])
    if not isinstance(compositions, list):
        raise ValueError("Invalid CycloneDX compositions.")
    if any(not isinstance(item, dict) or item.get("aggregate") != "complete" for item in compositions):
        entries.append(("Incomplete composition", None, []))
    return version, entries


def _cyclonedx_xml(raw):
    try:
        root = ElementTree.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except (ParseError, DefusedXmlException, ValueError, RecursionError) as exc:
        raise ValueError("Invalid or unsafe CycloneDX XML.") from exc
    prefix = "{http://cyclonedx.org/schema/bom/"
    if not root.tag.startswith(prefix) or not root.tag.endswith("}bom"):
        raise ValueError("Expected a CycloneDX XML document.")
    version = root.tag[len(prefix):].split("}", 1)[0]
    if version not in CYCLONEDX_VERSIONS:
        raise ValueError("Expected CycloneDX XML version 1.4, 1.5 or 1.6.")
    ns = f"{{http://cyclonedx.org/schema/bom/{version}}}"
    entries = []
    for node in root.iter(f"{ns}component"):
        entries.append((node.findtext(f"{ns}name"), node.findtext(f"{ns}version"),
                        [node.findtext(f"{ns}purl")]))
        if len(entries) > MAX_COMPONENTS:
            raise ValueError("SBOM contains too many components.")
    for _ in root.iter(f"{ns}service"):
        entries.append(("Service", None, []))
    for node in root.iter(f"{ns}composition"):
        if node.findtext(f"{ns}aggregate") != "complete":
            entries.append(("Incomplete composition", None, []))
    return version, entries


def _spdx_json(raw):
    data = _json_document(raw)
    version = data.get("spdxVersion")
    if version not in SPDX_VERSIONS:
        raise ValueError("Expected SPDX JSON version 2.2 or 2.3.")
    packages = data.get("packages", [])
    if not isinstance(packages, list):
        raise ValueError("Invalid SPDX packages.")
    entries = []
    for package in packages:
        if not isinstance(package, dict):
            raise ValueError("Invalid SPDX package.")
        refs = package.get("externalRefs", [])
        if not isinstance(refs, list) or not all(isinstance(ref, dict) for ref in refs):
            raise ValueError("Invalid SPDX external references.")
        purls = [ref.get("referenceLocator") for ref in refs
                 if str(ref.get("referenceType", "")).lower() in ("purl", "https://spdx.org/rdf/references/purl")]
        entries.append((package.get("name"), package.get("versionInfo"), purls))
    return version, entries


def _spdx_tag(raw):
    try:
        lines = raw.decode("utf-8-sig").splitlines()
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid SPDX tag-value encoding.") from exc
    version = None
    entries = []
    current = None
    in_text = False
    for line in lines:
        if in_text:
            if "</text>" in line:
                in_text = False
            continue
        if "<text>" in line and "</text>" not in line:
            in_text = True
        key, separator, value = line.partition(":")
        if not separator:
            continue
        value = value.strip()
        if key == "SPDXVersion":
            if version is not None:
                raise ValueError("Duplicate SPDX version.")
            version = value
        elif key == "PackageName":
            current = [value, None, []]
            entries.append(current)
            if len(entries) > MAX_COMPONENTS:
                raise ValueError("SBOM contains too many components.")
        elif key in ("FileName", "SnippetSPDXID", "Relationship", "AnnotationDate"):
            current = None
        elif current is not None and key == "PackageVersion":
            if current[1] is not None:
                raise ValueError("Duplicate SPDX package version.")
            current[1] = value
        elif current is not None and key == "ExternalRef":
            parts = value.split()
            if len(parts) == 3 and parts[1].lower() == "purl":
                current[2].append(parts[2])
    if in_text or version not in SPDX_VERSIONS:
        raise ValueError("Expected SPDX tag-value version 2.2 or 2.3.")
    return version, entries


def _component(name, version, purls):
    provided_name, provided_version = name, version
    name = name if isinstance(name, str) and len(name) <= 200 and name.isprintable() else None
    version = version if isinstance(version, str) and len(version) <= 64 and version.isprintable() else None
    component = {"name": name or "Unknown", "version": version, "ecosystem": "unknown",
                 "status": "skipped", "reason": "Missing or ambiguous package identity."}
    if (provided_name is not None and name is None) or (provided_version is not None and version is None):
        return component
    purls = [value for value in purls if value is not None]
    if len(purls) != 1 or not isinstance(purls[0], str) or len(purls[0]) > 2048:
        return component
    try:
        package = PackageURL.from_string(purls[0])
    except ValueError:
        return component
    component["ecosystem"] = package.type
    if package.type not in ("pypi", "composer"):
        component["reason"] = "Only PyPI and Composer packages can be analyzed."
        return component
    if package.subpath or package.qualifiers:
        return component
    if package.type == "composer":
        if not package.namespace or not package.name:
            return component
        actual_name = f"{package.namespace}/{package.name}"
        actual_version = package.version or version
        if (not valid_composer_identity(actual_name, actual_version)
                or (name and name not in (actual_name, package.name))
                or (version and package.version and version != package.version)):
            return component
        component.update(name=actual_name, version=actual_version, ecosystem="composer",
                         scope="unknown", status="ready", reason=None)
        return component
    if package.namespace:
        return component
    actual_name = package.name
    actual_version = package.version or version
    if not actual_name or not actual_version:
        return component
    try:
        if name and canonicalize_name(name) != canonicalize_name(actual_name):
            return component
        if version and package.version and Version(version) != Version(package.version):
            return component
        parsed = parse_pinned_requirements(f"{actual_name}=={actual_version}")
    except (ValueError, InvalidVersion):
        return component
    if len(parsed) != 1:
        return component
    component.update(name=parsed[0][0], version=parsed[0][1], ecosystem="pypi",
                     status="ready", reason=None)
    return component


def _dependency_records(raw, format):
    refs, edges = [], []
    present = False

    def add_edge(source, target):
        if not isinstance(source, str) or not isinstance(target, str):
            raise ValueError("Invalid SBOM dependency relationship.")
        if len(source) > 2048 or len(target) > 2048:
            raise ValueError("SBOM dependency reference is too long.")
        edges.append((source, target))
        if len(edges) > MAX_RELATIONSHIPS:
            raise ValueError("SBOM contains too many dependency relationships.")

    if format == "cyclonedx-json":
        data = _json_document(raw)

        def collect(items):
            for item in items:
                refs.append(item.get("bom-ref"))
                if "components" in item:
                    collect(item["components"])

        root = data.get("metadata", {}).get("component")
        if root is not None:
            collect([root])
        collect(data.get("components", []))
        refs.extend([None] * len(data.get("services", [])))
        refs.extend(None for item in data.get("compositions", [])
                    if not isinstance(item, dict) or item.get("aggregate") != "complete")
        present = "dependencies" in data
        dependencies = data.get("dependencies", [])
        if not isinstance(dependencies, list):
            raise ValueError("Invalid CycloneDX dependencies.")
        for item in dependencies:
            if not isinstance(item, dict) or not isinstance(item.get("dependsOn", []), list):
                raise ValueError("Invalid CycloneDX dependencies.")
            for target in item.get("dependsOn", []):
                add_edge(item.get("ref"), target)
    elif format == "cyclonedx-xml":
        root = ElementTree.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
        namespace = root.tag.split("}", 1)[0] + "}"
        refs = [node.get("bom-ref") for node in root.iter(f"{namespace}component")]
        refs.extend(None for _ in root.iter(f"{namespace}service"))
        refs.extend(None for node in root.iter(f"{namespace}composition")
                    if node.findtext(f"{namespace}aggregate") != "complete")
        dependencies = root.find(f"{namespace}dependencies")
        present = dependencies is not None
        if present:
            for item in dependencies.findall(f"{namespace}dependency"):
                for target in item.findall(f"{namespace}dependency"):
                    add_edge(item.get("ref"), target.get("ref"))
    elif format == "spdx-json":
        data = _json_document(raw)
        refs = [package.get("SPDXID") for package in data.get("packages", [])]
        present = "relationships" in data
        relationships = data.get("relationships", [])
        if not isinstance(relationships, list):
            raise ValueError("Invalid SPDX relationships.")
        for item in relationships:
            if not isinstance(item, dict):
                raise ValueError("Invalid SPDX relationships.")
            kind = item.get("relationshipType")
            if kind == "DEPENDS_ON":
                add_edge(item.get("spdxElementId"), item.get("relatedSpdxElement"))
            elif kind == "DEPENDENCY_OF":
                add_edge(item.get("relatedSpdxElement"), item.get("spdxElementId"))
    else:
        current = None
        in_text = False
        for line in raw.decode("utf-8-sig").splitlines():
            if in_text:
                if "</text>" in line:
                    in_text = False
                continue
            if "<text>" in line and "</text>" not in line:
                in_text = True
            key, separator, value = line.partition(":")
            if not separator:
                continue
            value = value.strip()
            if key == "PackageName":
                refs.append(None)
                current = len(refs) - 1
            elif key in ("FileName", "SnippetSPDXID", "Relationship", "AnnotationDate"):
                current = None
            elif current is not None and key == "SPDXID":
                refs[current] = value
            if key == "Relationship":
                present = True
                parts = value.split()
                if len(parts) != 3:
                    raise ValueError("Invalid SPDX relationship.")
                source, kind, target = parts
                if kind == "DEPENDS_ON":
                    add_edge(source, target)
                elif kind == "DEPENDENCY_OF":
                    add_edge(target, source)
    return refs, edges, present


def _attach_dependencies(raw, format, components):
    refs, edges, present = _dependency_records(raw, format)
    if not present:
        return
    if len(refs) != len(components):
        raise ValueError("SBOM dependency references do not match its components.")
    indexes = {}
    for index, ref in enumerate(refs):
        if isinstance(ref, str) and ref and len(ref) <= 2048 and ref.isprintable():
            indexes.setdefault(ref, []).append(index)
    for component in components:
        component["dependency_indices"] = []
        component["unresolved_dependencies"] = 0
    for source, target in edges:
        origins, destinations = indexes.get(source, []), indexes.get(target, [])
        if len(origins) != 1:
            continue
        origin = components[origins[0]]
        if len(destinations) != 1:
            origin["unresolved_dependencies"] += 1
        elif destinations[0] not in origin["dependency_indices"]:
            origin["dependency_indices"].append(destinations[0])


def parse_sbom(raw, format):
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_SBOM_BYTES:
        raise ValueError("SBOM must be between 1 byte and 2 MiB.")
    parsers = {"cyclonedx-json": _cyclonedx_json, "cyclonedx-xml": _cyclonedx_xml,
               "spdx-json": _spdx_json, "spdx-tag": _spdx_tag}
    if format not in parsers:
        raise ValueError("Select a supported SBOM format.")
    try:
        version, entries = parsers[format](raw)
    except RecursionError as exc:
        raise ValueError("SBOM nesting is too deep.") from exc
    if not entries or len(entries) > MAX_COMPONENTS:
        raise ValueError("SBOM must contain between 1 and 500 components.")
    components = [_component(*entry) for entry in entries]
    _attach_dependencies(raw, format, components)
    versions = defaultdict(set)
    for component in components:
        if component["status"] == "ready":
            ecosystem = component["ecosystem"]
            name = component["name"] if ecosystem == "composer" else canonicalize_name(component["name"])
            version_key = component["version"] if ecosystem == "composer" else Version(component["version"])
            versions[(ecosystem, name)].add(version_key)
    pins = {}
    for component in components:
        if component["status"] != "ready":
            continue
        ecosystem = component["ecosystem"]
        name = component["name"] if ecosystem == "composer" else canonicalize_name(component["name"])
        key = (ecosystem, name)
        if len(versions[key]) > 1:
            component.update(status="skipped", reason="Multiple versions of this package cannot be scanned together.")
        elif key in pins:
            component.update(status="duplicate", reason="Same package and version already included.")
        else:
            pins[key] = component
    skipped = sum(component["status"] == "skipped" for component in components)
    if any(key[0] == "composer" for key in pins):
        requirements = json.dumps({
            "schema": "vulnthree-sbom-v1",
            "python": [f'{item["name"]}=={item["version"]}' for key, item in pins.items() if key[0] == "pypi"],
            "composer": [{"name": item["name"], "version": item["version"]}
                         for key, item in pins.items() if key[0] == "composer"],
        }, separators=(",", ":"), ensure_ascii=True)
    else:
        requirements = "\n".join(f'{item["name"]}=={item["version"]}' for item in pins.values())
    return ParsedSBOM(format, version, components, requirements, skipped)


def scan_sbom_inventory(snapshot):
    """Scan legacy PyPI requirements or a strictly validated mixed inventory."""
    from core.scanner import scan_composer_packages, scan_requirements_content

    if not isinstance(snapshot, str) or len(snapshot) > MAX_SBOM_BYTES:
        raise ValueError("Invalid SBOM inventory snapshot.")
    if not snapshot.startswith("{"):
        return scan_requirements_content(snapshot)
    try:
        data = json.loads(snapshot, object_pairs_hook=_unique_json)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Invalid SBOM inventory snapshot.") from exc
    if (not isinstance(data, dict) or set(data) != {"schema", "python", "composer"}
            or data["schema"] != "vulnthree-sbom-v1"
            or not isinstance(data["python"], list) or not isinstance(data["composer"], list)
            or not data["composer"] or len(data["python"]) + len(data["composer"]) > MAX_COMPONENTS
            or not all(isinstance(item, str) and "\n" not in item and "\r" not in item for item in data["python"])):
        raise ValueError("Invalid SBOM inventory snapshot.")
    python_pins = "\n".join(data["python"])
    if python_pins:
        parsed = parse_pinned_requirements(python_pins)
        if len(parsed) != len(data["python"]):
            raise ValueError("Invalid SBOM inventory snapshot.")
    seen = set()
    composer = []
    for item in data["composer"]:
        if (not isinstance(item, dict) or set(item) != {"name", "version"}
                or not valid_composer_identity(item["name"], item["version"]) or item["name"] in seen):
            raise ValueError("Invalid SBOM inventory snapshot.")
        seen.add(item["name"])
        composer.append({**item, "scope": "unknown"})
    results = scan_requirements_content(python_pins) if python_pins else {}
    results.update(scan_composer_packages(composer))
    return results

"""Extract a bounded Python inventory from supported SBOM serializations."""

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


MAX_SBOM_BYTES = 2 * 1024 * 1024
MAX_COMPONENTS = 500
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
    name = name if isinstance(name, str) and len(name) <= 128 and name.isprintable() else None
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
    if package.type != "pypi":
        component["reason"] = "Only PyPI packages can be analyzed."
        return component
    if package.namespace or package.subpath or package.qualifiers:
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
    versions = defaultdict(set)
    for component in components:
        if component["status"] == "ready":
            versions[canonicalize_name(component["name"])].add(Version(component["version"]))
    pins = {}
    for component in components:
        if component["status"] != "ready":
            continue
        key = canonicalize_name(component["name"])
        if len(versions[key]) > 1:
            component.update(status="skipped", reason="Multiple versions of this package cannot be scanned together.")
        elif key in pins:
            component.update(status="duplicate", reason="Same package and version already included.")
        else:
            pins[key] = f'{component["name"]}=={component["version"]}'
    skipped = sum(component["status"] == "skipped" for component in components)
    return ParsedSBOM(format, version, components, "\n".join(pins.values()), skipped)

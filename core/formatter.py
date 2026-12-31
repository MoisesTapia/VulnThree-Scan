from cyclonedx.model import XsUri
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
import xml.etree.ElementTree as ET
from cyclonedx.model.vulnerability import (
    Vulnerability,
    VulnerabilityRating,
    VulnerabilityScoreSource,
    VulnerabilitySeverity,
    VulnerabilityReference,
    VulnerabilitySource,
)
from cyclonedx.output.json import JsonV1Dot5
from packageurl import PackageURL
import json
import os
import uuid
from datetime import datetime, timezone
import re
import html

from core import __version__

def sanitize_xml_input(input_str):
    """Sanitizes inputs to prevent XML injections."""
    if not isinstance(input_str, str):
        return ""
    
    # Escapar caracteres especiales de XML
    input_str = html.escape(input_str)
    
    # Eliminar caracteres peligrosos
    dangerous_chars = ['<', '>', '&', '"', "'", '`', '$', '(', ')', '{', '}', '[', ']', ';', '|', '&']
    for char in dangerous_chars:
        input_str = input_str.replace(char, '')
    
    # Limitar la longitud
    input_str = input_str[:100]
    
    # Validar que solo contenga caracteres seguros
    if not re.match(r'^[a-zA-Z0-9_.-]+$', input_str):
        # Si no cumple el patrón, devolver una cadena segura
        input_str = re.sub(r'[^a-zA-Z0-9_.-]', '', input_str)[:50]
    
    return input_str


def generate_consistent_filename(base_name, extension, output_dir="reports"):
    """Generates a consistent filename for all reports."""
    # Sanitizar el nombre base
    safe_base_name = re.sub(r'[^a-zA-Z0-9_.-]', '_', base_name)[:50]
    # Remover dobles guiones bajos
    safe_base_name = re.sub(r'_+', '_', safe_base_name)
    # Remover guiones bajos al inicio o final
    safe_base_name = safe_base_name.strip('_')
    
    # Si el nombre queda vacío, usar un nombre por defecto
    if not safe_base_name:
        safe_base_name = "vulnthree_report"
    
    # Generar el nombre de archivo completo
    filename = f"{safe_base_name}.{extension}"
    return os.path.join(output_dir, filename)


def _ensure_output_dir(output_dir):
    if os.path.exists(output_dir) and not os.path.isdir(output_dir):
        raise NotADirectoryError(f"The specified path is not a directory: {output_dir}")
    if not os.path.exists(output_dir):
        os.makedirs(output_dir, exist_ok=True)
        print(f"📁 Output directory created: {output_dir}")


def to_json(data, output_dir="reports"):
    """Saves results in plain JSON format."""
    _ensure_output_dir(output_dir)
    path = generate_consistent_filename("vulnthree_report", "json", output_dir)
    with open(path, "w") as f:
        json.dump(data, f, indent=4)
    print(f"✅ JSON report saved in: {path}")


def _python_identity(package, version):
    from core.requirements import parse_pinned_requirements

    try:
        parsed = parse_pinned_requirements(f"{package}=={version}")
        if len(parsed) != 1:
            raise ValueError("Expected one package.")
    except ValueError:
        print(f"⚠️ Cannot identify package {sanitize_xml_input(package)} as a pinned PyPI artifact.")
        return sanitize_xml_input(package), sanitize_xml_input(version), None
    name, exact_version = parsed[0]
    return name, exact_version, PackageURL(type="pypi", name=name, version=exact_version)


def _package_identity(package, info):
    if info.get("ecosystem") != "composer":
        return _python_identity(package, info.get("version", ""))
    from core.composer import valid_composer_identity

    version = info.get("version", "")
    if not valid_composer_identity(package, version):
        raise ValueError("Invalid Composer package identity in report.")
    vendor, name = package.split("/", 1)
    return package, version, PackageURL(type="composer", namespace=vendor, name=name, version=version)


def to_cyclonedx(data, output_dir="reports"):
    _ensure_output_dir(output_dir)

    # Crear BOM con serial y timestamp manual (sin usar Metadata)
    bom = Bom()
    bom.serial_number = uuid.uuid4()
    bom.timestamp = datetime.now(timezone.utc)
    # NOTA: no se agrega bom.metadata para compatibilidad

    # Agregar herramienta como componente (opcional, simbólico)
    tool_component = Component(
        name="vulnthree",
        version=__version__,
        type=ComponentType.APPLICATION,
        publisher="cl0wnr3v"
    )
    bom.components.add(tool_component)

    for package, info in data.items():
        # Sanitizar entradas
        package, version, purl = _package_identity(package, info)
        
        component = Component(
            name=package,
            version=version,
            type=ComponentType.LIBRARY,
            purl=purl,
        )
        bom.components.add(component)

        for vuln in info.get("vulnerabilities", []):
            vuln_id = vuln.get("id", "N/A")
            summary = vuln.get("summary") or "No description"
            severity_raw = vuln.get("severity", "").lower()

            severity = VulnerabilitySeverity.UNKNOWN
            if "critical" in severity_raw:
                severity = VulnerabilitySeverity.CRITICAL
            elif "high" in severity_raw:
                severity = VulnerabilitySeverity.HIGH
            elif "medium" in severity_raw:
                severity = VulnerabilitySeverity.MEDIUM
            elif "low" in severity_raw:
                severity = VulnerabilitySeverity.LOW

            vuln_obj = Vulnerability(
                id=vuln_id,
                source=None,
                ratings=[
                    VulnerabilityRating(
                        score=None,
                        severity=severity,
                        method=VulnerabilityScoreSource.OTHER
                    )
                ],
                description=summary
            )

            for ref in vuln.get("references", []):
                url = ref.get("url")
                if url:
                    try:
                        xs_url = XsUri(url)
                        source = VulnerabilitySource(name="reference", url=xs_url)
                        vuln_obj.references.add(VulnerabilityReference(source=source))
                    except Exception:
                        pass

            vuln_obj.affects.add(component)
            bom.vulnerabilities.add(vuln_obj)

    outputter = JsonV1Dot5(bom=bom)
    output = outputter.output_as_string()

    # Generar nombre de archivo consistente
    path = generate_consistent_filename("vulnthree_cyclonedx", "cdx.json", output_dir)
    
    with open(path, "w") as f:
        f.write(output)

    print(f"✅ Reporte CycloneDX guardado en: {path}")

def to_spdx(data, output_dir="reports"):
    """Generates a report in SPDX format (real JSON v2.2)."""
    _ensure_output_dir(output_dir)
    
    # Generar nombre de archivo consistente
    path = generate_consistent_filename("vulnthree_spdx", "spdx.json", output_dir)

    now = datetime.now(timezone.utc)
    spdx_document = {
        "spdxVersion": "SPDX-2.2",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "vulnthree-report",
        "documentNamespace": f"http://spdx.org/spdxdocs/vulnthree-{now.isoformat().replace('+00:00', 'Z')}",
        "creationInfo": {
            "created": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": [
                "Tool: vulnthree",
                "Author: cl0wnr3v"
            ]
        },
        "packages": []
    }

    for index, (package, info) in enumerate(data.items(), 1):
        # Sanitizar entradas
        package, version, purl = _package_identity(package, info)
        
        pkg = {
            "name": package,
            "SPDXID": f"SPDXRef-{re.sub(r'[^A-Za-z0-9.-]', '-', package)}-{index}",
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION"
        }
        if purl:
            pkg["externalRefs"] = [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": str(purl),
            }]

        vulnerabilities = []
        for vuln in info.get("vulnerabilities", []):
            aliases = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]
            vuln_id = aliases[0] if aliases else vuln.get("id", "N/A")
            summary = vuln.get("summary") or "Sin descripción"

            vulnerabilities.append({
                "vulnerabilityId": vuln_id,
                "description": summary
            })

        if vulnerabilities:
            pkg["hasVulnerabilities"] = vulnerabilities

        spdx_document["packages"].append(pkg)

    with open(path, "w") as f:
        json.dump(spdx_document, f, indent=4)
    print(f"✅ SPDX report saved in: {path}")

def to_swid(data, output_dir="reports"):
    _ensure_output_dir(output_dir)
    
    # Generar nombre de archivo consistente
    path = generate_consistent_filename("vulnthree_swid", "swid.xml", output_dir)

    root = ET.Element("SoftwareInventory", xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd")

    for package, info in data.items():
        # Sanitizar entradas
        if info.get("ecosystem") == "composer":
            package, _, _ = _package_identity(package, info)
        else:
            package = sanitize_xml_input(package)
        version = sanitize_xml_input(info.get("version", "N/A"))
        tag_id = f"{package}-{version}-{uuid.uuid4()}"

        software_identity = ET.SubElement(root, "SoftwareIdentity", {
            "name": package,
            "version": version,
            "tagId": tag_id,
            "patch": "false",
            "xml:lang": "en-US"
        })

        # Entidad generadora
        ET.SubElement(software_identity, "Entity", {
            "name": "cl0wnr3v",
            "role": "tagCreator"
        })

        # Agregar vulnerabilidades como Notes (sin exponer información sensible)
        for vuln in info.get("vulnerabilities", []):
            aliases = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]
            cve = aliases[0] if aliases else vuln.get("id", "N/A")
            # Sanitizar entradas
            cve = sanitize_xml_input(cve)
            
            # No incluir el resumen completo para evitar exposición de información sensible
            # Solo incluir una referencia al CVE
            note = ET.SubElement(software_identity, "Link", {
                "rel": "vulnerability",
                "href": f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve}"
            })
            note.tail = f" Identified vulnerability: {cve}"

    # Escribir XML bonito
    tree = ET.ElementTree(root)
    ET.indent(tree, space="  ", level=0)
    tree.write(path, encoding="utf-8", xml_declaration=True)
    print(f"✅ SWID report saved in: {path}")

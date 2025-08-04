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
import json
import os
import uuid
from datetime import datetime
import re
import html

def sanitize_xml_input(input_str):
    """Sanitiza las entradas para prevenir inyecciones XML."""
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
    """Genera un nombre de archivo consistente para todos los reportes."""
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

def to_json(data, output_dir="reports"):
    """Guarda los resultados en formato JSON plano."""
    # Verificar si el directorio de salida existe, si no, crearlo
    if not os.path.exists(output_dir):
        try:
            os.makedirs(output_dir, exist_ok=True)
            print(f"📁 Directorio de salida creado: {output_dir}")
        except Exception as e:
            print(f"❌ Error al crear el directorio de salida: {e}")
            return
    elif not os.path.isdir(output_dir):
        print(f"❌ El path especificado no es un directorio: {output_dir}")
        return
    
    # Generar nombre de archivo consistente
    path = generate_consistent_filename("vulnthree_report", "json", output_dir)
    try:
        with open(path, "w") as f:
            json.dump(data, f, indent=4)
        print(f"✅ Reporte JSON guardado en: {path}")
    except Exception as e:
        print(f"❌ Error al guardar el reporte JSON: {e}")

def to_cyclonedx(data, output_dir="reports"):
    # Verificar si el directorio de salida existe, si no, crearlo
    if not os.path.exists(output_dir):
        try:
            os.makedirs(output_dir, exist_ok=True)
            print(f"📁 Directorio de salida creado: {output_dir}")
        except Exception as e:
            print(f"❌ Error al crear el directorio de salida: {e}")
            return
    elif not os.path.isdir(output_dir):
        print(f"❌ El path especificado no es un directorio: {output_dir}")
        return

    # Crear BOM con serial y timestamp manual (sin usar Metadata)
    bom = Bom()
    bom.serial_number = uuid.uuid4()
    bom.timestamp = datetime.utcnow()
    # NOTA: no se agrega bom.metadata para compatibilidad

    # Agregar herramienta como componente (opcional, simbólico)
    tool_component = Component(
        name="vulnthree",
        version="0.1.0",
        type=ComponentType.APPLICATION,
        publisher="cl0wnr3v"
    )
    bom.components.add(tool_component)

    for package, info in data.items():
        # Sanitizar entradas
        package = sanitize_xml_input(package)
        version = sanitize_xml_input(info.get("version", ""))
        
        component = Component(
            name=package,
            version=version,
            type=ComponentType.LIBRARY
        )
        bom.components.add(component)

        for vuln in info.get("vulnerabilities", []):
            vuln_id = vuln.get("id", "N/A")
            summary = vuln.get("summary") or "Sin descripción"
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
    """Genera un reporte en formato SPDX (JSON v2.2 real)."""
    # Verificar si el directorio de salida existe, si no, crearlo
    if not os.path.exists(output_dir):
        try:
            os.makedirs(output_dir, exist_ok=True)
            print(f"📁 Directorio de salida creado: {output_dir}")
        except Exception as e:
            print(f"❌ Error al crear el directorio de salida: {e}")
            return
    elif not os.path.isdir(output_dir):
        print(f"❌ El path especificado no es un directorio: {output_dir}")
        return
    
    # Generar nombre de archivo consistente
    path = generate_consistent_filename("vulnthree_spdx", "spdx.json", output_dir)

    from datetime import datetime

    spdx_document = {
        "spdxVersion": "SPDX-2.2",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "vulnthree-report",
        "documentNamespace": f"http://spdx.org/spdxdocs/vulnthree-{datetime.utcnow().isoformat()}Z",
        "creationInfo": {
            "created": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": [
                "Tool: vulnthree",
                "Author: cl0wnr3v"
            ]
        },
        "packages": []
    }

    for package, info in data.items():
        # Sanitizar entradas
        package = sanitize_xml_input(package)
        version = sanitize_xml_input(info.get("version", "N/A"))
        
        pkg = {
            "name": package,
            "SPDXID": f"SPDXRef-{package}",
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION"
        }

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

    try:
        with open(path, "w") as f:
            json.dump(spdx_document, f, indent=4)
        print(f"✅ Reporte SPDX guardado en: {path}")
    except Exception as e:
        print(f"❌ Error al guardar el reporte SPDX: {e}")

def to_swid(data, output_dir="reports"):
    # Verificar si el directorio de salida existe, si no, crearlo
    if not os.path.exists(output_dir):
        try:
            os.makedirs(output_dir, exist_ok=True)
            print(f"📁 Directorio de salida creado: {output_dir}")
        except Exception as e:
            print(f"❌ Error al crear el directorio de salida: {e}")
            return
    elif not os.path.isdir(output_dir):
        print(f"❌ El path especificado no es un directorio: {output_dir}")
        return
    
    # Generar nombre de archivo consistente
    path = generate_consistent_filename("vulnthree_swid", "swid.xml", output_dir)

    root = ET.Element("SoftwareInventory", xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd")

    for package, info in data.items():
        # Sanitizar entradas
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
            note.tail = f" Vulnerabilidad identificada: {cve}"

    # Escribir XML bonito
    tree = ET.ElementTree(root)
    ET.indent(tree, space="  ", level=0)
    try:
        tree.write(path, encoding="utf-8", xml_declaration=True)
        print(f"✅ Reporte SWID guardado en: {path}")
    except Exception as e:
        print(f"❌ Error al guardar el reporte SWID: {e}")

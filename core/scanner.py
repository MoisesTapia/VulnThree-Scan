import os
import subprocess
import json
import re
import requests
import tempfile
import pkginfo
import sys
import time
from functools import lru_cache
from typing import Any, Dict, List, Optional
from bs4 import BeautifulSoup

# Importar la configuración
try:
    from .config import config
except ImportError:
    # Fallback for when running from outside the package
    from config import config

# Importar el mapeador de CPE si existe
try:
    from .cpe_mapper import map_package_to_cpe, search_cve_by_cpe, version_range_evidence
    CPE_MAPPER_AVAILABLE = True
except ImportError:
    try:
        # Fallback for when running from outside the package
        from cpe_mapper import map_package_to_cpe, search_cve_by_cpe, version_range_evidence
        CPE_MAPPER_AVAILABLE = True
    except ImportError:
        CPE_MAPPER_AVAILABLE = False
        print("⚠️ The cpe_mapper module was not found. Using keyword search as a fallback..")

OSV_API_URL = "https://api.osv.dev/v1/query"


from .cache import SimpleCache
from .http_client import request as provider_request


# Instancia global de caché para OSV
osv_cache = SimpleCache('osv', max_size=1000, persist=True)

# Instancia global de caché para NVD
nvd_cache = SimpleCache('nvd', max_size=1000, persist=True)

# Instancia global de caché para Snyk
snyk_cache = SimpleCache('snyk', max_size=1000, persist=True)

from .utils import sanitize_input, sanitize_package_name, sanitize_version, sanitize_file_path


def get_installed_libraries() -> List[str]:
    try:
        output = subprocess.check_output(["pip", "freeze"], timeout=300).decode()
    except subprocess.TimeoutExpired:
        print("❌ Command 'pip freeze' timed out after 300 seconds.")
        return []
    libraries = [line.strip() for line in output.splitlines() if "==" in line]
    # Sanitizar los nombres de las librerías
    sanitized_libs = []
    for lib in libraries:
        lib_name = lib.split("==")[0]
        sanitized_name = sanitize_input(lib_name)
        if sanitized_name:  # Solo agregar si la sanitización no resulta en cadena vacía
            sanitized_libs.append(sanitized_name)
    return sanitized_libs

def scan_specific_libs(lib_list: List[str]) -> Dict[str, Dict[str, Any]]:
    """Escanea una lista de librerías en formato nombre==version con validación robusta."""
    from core.requirements import parse_pinned_requirements

    results = {}
    for lib, version in parse_pinned_requirements("\n".join(lib_list)):
        results[lib] = osv_vuln_check(lib, version)

    return results

def scan_from_requirements(file_path: str) -> Dict[str, Dict[str, Any]]:
    # Validar la ruta del archivo sin destruir caracteres validos
    file_path = sanitize_file_path(file_path)

    # Verificar que el archivo existe tal como se proporciona
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"❌ The file '{file_path}' does not exist.")
    
    # Verify file size (protection against DoS)
    file_size = os.path.getsize(file_path)
    if file_size > 10 * 1024 * 1024:  # 10 MB limit
        raise ValueError(f"❌ The file '{file_path}' is too large ({file_size} bytes). Limit: 10MB.")
    
    # Verify read permissions
    if not os.access(file_path, os.R_OK):
        raise PermissionError(f"❌ No read permissions for the file '{file_path}'.")

    with open(file_path, "r", encoding='utf-8') as f:
        return scan_requirements_content(f.read())


def scan_requirements_content(content: str) -> Dict[str, Dict[str, Any]]:
    from core.requirements import parse_pinned_requirements

    packages = parse_pinned_requirements(content)
    results = {}
    for lib, version in packages:
        print(f"📦 Scanning: {lib}=={version}")
        results[lib] = osv_vuln_check(lib, version)
    return results

def get_installed_version(package_name: str) -> str:
    # Sanitize package name
    package_name = sanitize_input(package_name)
    
    try:
        # Validate that package name is safe
        if not package_name:
            return "unknown"
        output = subprocess.check_output(["pip", "show", package_name], timeout=300).decode()
        for line in output.splitlines():
            if line.startswith("Version:"):
                return line.split(":", 1)[1].strip()
    except subprocess.TimeoutExpired:
        print(f"❌ Command 'pip show {package_name}' timed out after 300 seconds.")
        return "unknown"
    except subprocess.CalledProcessError:
        return "unknown"
    return "unknown"

def osv_vuln_check(lib: str, version: str) -> Dict[str, Any]:
    """Consult real vulnerabilities in OSV.dev for a library with cache."""
    # Create cache key
    cache_key = f"{lib}:{version}"
    
    # Verify if we have a result in cache
    cached_result = osv_cache.get(cache_key)
    if cached_result is not None:
        print(f"  🔄 Using cached result for {lib}=={version}")
        return cached_result
    
    try:
        payload = {
            "package": {
                "name": lib,
                "ecosystem": "PyPI"
            },
            "version": version
        }
        response = provider_request("post", OSV_API_URL, json=payload)
        
        # Specific handling of different HTTP error codes
        if response.status_code == 400:
            return {
                "version": version,
                "error": "❌ Error in the request: Invalid parameters sent to the OSV API"
            }
        elif response.status_code == 404:
            return {
                "version": version,
                "error": "⚠️  No vulnerabilities found for this library and version"
            }
        elif response.status_code == 429:
            return {
                "version": version,
                "error": "⏳ Rate limit exceeded. Please wait before making more requests"
            }
        elif response.status_code >= 500:
            result = {
                "version": version,
                "error": "🔥 Internal server error of OSV. Please try again later"
            }
            # Store result in cache
            osv_cache.set(cache_key, result)
            return result
        
        # For other non-specific error codes
        response.raise_for_status()
        data = response.json()

        if not isinstance(data, dict) or ("vulns" not in data and data and "next_page_token" not in data):
            return {"version": version, "error": "OSV returned an unrecognized response."}
        vulns = data.get("vulns", [])
        if not isinstance(vulns, list):
            return {"version": version, "error": "OSV returned an invalid vulnerability list."}

        valid_vulns = [v for v in vulns if isinstance(v, dict) and isinstance(v.get("id"), str) and v["id"]]

        result = {
            "version": version,
            "vulnerabilities": [
                {
                    "id": v.get("id"),
                    "summary": v.get("summary"),
                    "details": v.get("details"),
                    "severity": extract_severity(v),
                    "raw_severity": v.get("severity", []),
                    "references": v.get("references", []),
                    "aliases": v.get("aliases", [])
                }
                for v in valid_vulns
            ]
        }
        issues = []
        if len(valid_vulns) != len(vulns):
            issues.append("OSV returned invalid findings.")
        if data.get("next_page_token"):
            issues.append("OSV results are paginated; additional pages were not retrieved.")
        if issues:
            result["coverage_status"] = "partial" if valid_vulns else "failed"
            result["coverage_error"] = " ".join(issues)

        # Store result in cache
        osv_cache.set(cache_key, result)
        return result

    except requests.RequestException as e:
        result = {
            "version": version,
            "error": f"❌ Network error consulting OSV: {str(e)}"
        }
        osv_cache.set(cache_key, result)
        return result
    except json.JSONDecodeError as e:
        result = {
            "version": version,
            "error": f"❌ Error processing OSV response: Invalid JSON format"
        }
        osv_cache.set(cache_key, result)
        return result
    except Exception as e:
        return {
            "version": version,
            "error": f"❌ Unexpected error consulting OSV: {str(e)}"
        }


def nvd_vuln_check(lib: str, version: str, api_key: Optional[str] = None) -> Dict[str, Any]:
    """Return NVD candidates and range evidence, not verified applicability."""
    if api_key is None:
        api_key = config.get_nvd_api_key()
    try:
        cpe_name = map_package_to_cpe(lib) if CPE_MAPPER_AVAILABLE else None
        if cpe_name:
            cve_data = search_cve_by_cpe(cpe_name, api_key)
        else:
            response = provider_request(
                "get", "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"keywordSearch": lib, "resultsPerPage": 100, "noRejected": ""},
                headers={"apiKey": api_key} if api_key else {},
            )
            response.raise_for_status()
            cve_data = response.json()
        if (not isinstance(cve_data, dict) or not isinstance(cve_data.get("vulnerabilities"), list)
            or not isinstance(cve_data.get("totalResults"), int)):
            return {"version": version, "error": "NVD returned an unrecognized response."}
        vulnerabilities = []
        malformed = False
        for item in cve_data["vulnerabilities"]:
            cve = item.get("cve") if isinstance(item, dict) else None
            if not isinstance(cve, dict) or not isinstance(cve.get("id"), str) or not cve["id"]:
                malformed = True
                continue
            descriptions = cve.get("descriptions")
            description = next(
                (entry.get("value") for entry in descriptions or []
                 if isinstance(entry, dict) and entry.get("lang") == "en" and isinstance(entry.get("value"), str)),
                "No description available",
            ) if isinstance(descriptions, list) else "No description available"
            severity = {}
            metrics = cve.get("metrics")
            if isinstance(metrics, dict):
                for key, label in (("cvssMetricV40", "CVSS v4"), ("cvssMetricV31", "CVSS v3.1"),
                                   ("cvssMetricV30", "CVSS v3.0"), ("cvssMetricV2", "CVSS v2")):
                    values = metrics.get(key)
                    if isinstance(values, list) and values and isinstance(values[0], dict):
                        cvss_data = values[0].get("cvssData")
                        if isinstance(cvss_data, dict):
                            severity = {"score": cvss_data.get("baseScore"), "type": label}
                            break
            references = cve.get("references")
            vulnerabilities.append({
                "id": cve["id"], "summary": description, "details": description,
                "severity": severity, "references": [
                    {"url": ref["url"]} for ref in references
                    if isinstance(ref, dict) and isinstance(ref.get("url"), str)
                ] if isinstance(references, list) else [],
                "aliases": [], "applicability": "unverified",
                "version_evidence": version_range_evidence(cve, cpe_name, version) if cpe_name else [],
            })
        result = {
            "version": version,
            "vulnerabilities": vulnerabilities,
            "coverage_status": "partial",
            "coverage_error": "NVD product identity and full applicability are unverified."
                              + (" Results are truncated." if cve_data["totalResults"] > len(cve_data["vulnerabilities"]) else "")
                              + (" Some findings were malformed." if malformed else ""),
        }
        return result
    except (requests.RequestException, ValueError, TypeError) as e:
        return {
            "version": version,
            "error": f"Error consulting NVD: {e}",
            }


def snyk_vuln_check(lib: str, version: str, api_token: Optional[str] = None) -> Dict[str, Any]:
    """Query Snyk's documented v1 pip test endpoint, or its public page."""
    from packaging.utils import canonicalize_name
    from packaging.version import InvalidVersion, Version
    from urllib.parse import quote

    if api_token is None:
        api_token = config.get_snyk_api_key()
    if api_token:
        try:
            headers = {"Authorization": f"token {api_token}", "Accept": "application/json"}
            url = f"https://api.snyk.io/v1/test/pip/{quote(lib, safe='')}/{quote(version, safe='')}"
            response = provider_request("get", url, headers=headers, allow_redirects=False)
            if response.status_code == 200:
                data = response.json()
                if (not isinstance(data, dict) or not isinstance(data.get("ok"), bool)
                    or data.get("packageManager") != "pip"
                    or not isinstance(data.get("issues"), dict)
                    or not isinstance(data["issues"].get("vulnerabilities"), list)
                    or not isinstance(data.get("org"), dict)
                    or not isinstance(data["org"].get("id"), str)):
                    return {"version": version, "error": "Snyk API returned an unrecognized response."}
                vulnerabilities = []
                incomplete = False
                for vuln in data["issues"]["vulnerabilities"]:
                    if not isinstance(vuln, dict) or not isinstance(vuln.get("id"), str) or not vuln["id"]:
                        incomplete = True
                        continue
                    try:
                        same_package = (
                            isinstance(vuln.get("package"), str)
                            and isinstance(vuln.get("version"), str)
                            and canonicalize_name(vuln["package"]) == canonicalize_name(lib)
                            and Version(vuln["version"]) == Version(version)
                        )
                    except InvalidVersion:
                        same_package = False
                    if not same_package:
                        incomplete = True
                        continue
                    identifiers = vuln.get("identifiers")
                    aliases = identifiers.get("CVE", []) if isinstance(identifiers, dict) else []
                    score = vuln.get("cvssScore")
                    label = vuln.get("severity")
                    severity = (
                        {"score": score, "type": "CVSS"}
                        if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10
                        else label.lower() if isinstance(label, str) and label.lower() in ("critical", "high", "medium", "low")
                        else "UNKNOWN"
                    )
                    vulnerabilities.append({
                        "id": vuln["id"],
                        "title": vuln.get("title"),
                        "severity": severity,
                        "description": vuln.get("description"),
                        "references": [{"url": vuln["url"]}] if isinstance(vuln.get("url"), str) else [],
                        "aliases": aliases if isinstance(aliases, list) else [],
                        "raw_severity": {"label": label, "cvssScore": score, "CVSSv3": vuln.get("CVSSv3")},
                    })
                result = {"version": version, "vulnerabilities": vulnerabilities}
                if incomplete:
                    result["coverage_status"] = "partial"
                    result["coverage_error"] = "Some Snyk findings could not be attributed to this package version."
                return result
            return {"version": version, "error": f"Error consulting Snyk API: HTTP {response.status_code}"}
        except requests.RequestException as e:
            return {"version": version, "error": f"Network error consulting Snyk API: {e}"}
        except ValueError:
            return {"version": version, "error": "Snyk API returned invalid JSON."}
    return snyk_public_vuln_check(lib, version)

def snyk_public_vuln_check(lib: str, version: str) -> Dict[str, Any]:
    """Consult real vulnerabilities in the public Snyk database using web scraping."""
    # Create cache key
    cache_key = f"{lib}:{version}:public"
    
    # Verify if we have a result in cache
    cached_result = snyk_cache.get(cache_key)
    if cached_result is not None:
        print(f"  🔄 Using cached result for {lib}=={version} (Snyk public)")
        if "error" in cached_result:
            return cached_result
        return {
            **cached_result,
            "coverage_status": "partial",
            "coverage_error": "Snyk public HTML coverage cannot be verified.",
        }
    
    try:
        # Build the URL of the public Snyk database
        url = f"https://security.snyk.io/package/pip/{lib}/{version}"
        
        # Make the request to the Snyk page
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }
        response = provider_request("get", url, headers=headers)
        
        # Verify if the request was successful
        if response.status_code == 200:
            # Parse the HTML content to extract vulnerabilities
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(response.text, 'html.parser')
            
            vulnerabilities = []
            
            # Search for all vulnerability tables (can have multiple sections)
            vuln_tables = soup.find_all('table', class_='vue--table')
            
            # Also search for other possible containers of vulnerabilities
            additional_vulns = soup.find_all('div', class_='vue--card__content')
            
            # Process all tables found
            for vuln_table in vuln_tables:
                # Search for all rows of the table
                vuln_rows = vuln_table.find_all('tr')
                
                # Process each row of the table (except the first one which is the header)
                for i, row in enumerate(vuln_rows):
                    # Skip the first row which is the header
                    if i == 0:
                        continue
                    
                    # Extract the cells of the row
                    cells = row.find_all('td')
                    if len(cells) >= 3:  # Ensure there are enough cells
                        # Extract information from each vulnerability
                        # First cell: vulnerability name and link
                        name_cell = cells[0]
                        title_elem = name_cell.find('a', class_='vue--anchor')
                        if not title_elem:
                            title_elem = name_cell.find('a')
                        title = title_elem.text.strip() if title_elem else "No title"
                        
                        # Extract vulnerability ID
                        vuln_id = "N/A"
                        if title_elem and 'href' in title_elem.attrs:
                            vuln_link = title_elem['href']
                            # Extract ID from the link
                            if '/vuln/' in vuln_link:
                                vuln_id = vuln_link.split('/vuln/')[-1]
                        
                        # Second cell: severity
                        severity_cell = cells[1]
                        severity_elem = severity_cell.find('ul', class_='severity')
                        severity = "Unknown"
                        if severity_elem:
                            severity_item = severity_elem.find('li')
                            if severity_item:
                                severity_text_elem = severity_item.find('abbr', class_='severity__text')
                                if not severity_text_elem:
                                    severity_text_elem = severity_item.find('span', class_='severity__text')
                                severity = severity_text_elem.text.strip() if severity_text_elem else "Unknown"
                        
                        # Third cell: description
                        desc_cell = cells[2]
                        description = desc_cell.text.strip() if desc_cell else "No description"
                        
                        # Verify if there is already a vulnerability with the same ID to avoid duplicates
                        existing_vuln = any(vuln['id'] == vuln_id for vuln in vulnerabilities)
                        if not existing_vuln:
                            vuln_data = {
                                "id": vuln_id,
                                "title": title,
                                "severity": {
                                    "score": severity,
                                    "type": "text"
                                },
                                "description": description,
                                "references": [{"url": f"https://security.snyk.io{vuln_link}" if 'vuln_link' in locals() else f"https://security.snyk.io/vuln/{vuln_id}" if vuln_id != "N/A" else url}],
                                "aliases": []
                            }
                            vulnerabilities.append(vuln_data)
            
            # Process additional vulnerabilities outside of tables
            for vuln_section in additional_vulns:
                # Search for vulnerability links
                vuln_links = vuln_section.find_all('a', href=lambda x: x and '/vuln/' in x)
                
                for vuln_link_elem in vuln_links:
                    title = vuln_link_elem.text.strip() if vuln_link_elem else "No title"
                    vuln_link = vuln_link_elem['href'] if vuln_link_elem and 'href' in vuln_link_elem.attrs else ""
                    
                    # Extract vulnerability ID
                    vuln_id = "N/A"
                    if '/vuln/' in vuln_link:
                        vuln_id = vuln_link.split('/vuln/')[-1]
                    
                    # Verify if there is already a vulnerability with the same ID to avoid duplicates
                    existing_vuln = any(vuln['id'] == vuln_id for vuln in vulnerabilities)
                    if not existing_vuln and vuln_id != "N/A":
                        # Search for severity and description associated
                        severity = "Unknown"
                        description = "No description"
                        
                        # Try to find severity
                        parent = vuln_link_elem.find_parent()
                        if parent:
                            severity_elem = parent.find('ul', class_='severity')
                            if not severity_elem:
                                severity_elem = parent.find('span', class_='severity')
                            
                            if severity_elem:
                                severity_text_elem = severity_elem.find('abbr', class_='severity__text')
                                if not severity_text_elem:
                                    severity_text_elem = severity_elem.find('span', class_='severity__text')
                                severity = severity_text_elem.text.strip() if severity_text_elem else "Unknown"
                            
                            # Try to find description
                            desc_elem = parent.find('div', class_='vulns-table__description')
                            if not desc_elem:
                                desc_elem = parent.find('p')
                            description = desc_elem.text.strip() if desc_elem else "No description"
                        
                        vuln_data = {
                            "id": vuln_id,
                            "title": title,
                            "severity": {
                                "score": severity,
                                "type": "text"
                            },
                            "description": description,
                            "references": [{"url": f"https://security.snyk.io{vuln_link}"}],
                            "aliases": []
                        }
                        vulnerabilities.append(vuln_data)
            
            # Fallback: search for alternative selectors if no vulnerabilities were found
            if not vulnerabilities:
                # Search for elements with the class that contains the vulnerabilities
                vuln_elements = soup.find_all('td', class_='table__data-cell--first-row')
                
                for element in vuln_elements:
                    # Extract information from each vulnerability
                    title_elem = element.find('a', class_='anchor')
                    if not title_elem:
                        title_elem = element.find('a')
                    title = title_elem.text.strip() if title_elem else "No title"
                    
                    # Extract vulnerability ID
                    vuln_id = "N/A"
                    if title_elem and 'href' in title_elem.attrs:
                        vuln_link = title_elem['href']
                        # Extract ID from the link
                        if '/vuln/' in vuln_link:
                            vuln_id = vuln_link.split('/vuln/')[-1]
                    
                    # Extract severity
                    severity_elem = element.find('ul', class_='severity')
                    severity = "Unknown"
                    if severity_elem:
                        severity_item = severity_elem.find('li')
                        if severity_item:
                            severity_text_elem = severity_item.find('abbr', class_='severity__text')
                            if not severity_text_elem:
                                severity_text_elem = severity_item.find('span', class_='severity__text')
                            severity = severity_text_elem.text.strip() if severity_text_elem else "Unknown"
                    
                    # Extract description
                    desc_elem = element.find('div', class_='vulns-table__description')
                    if not desc_elem:
                        desc_elem = element.find('p')
                    description = desc_elem.text.strip() if desc_elem else "No description"
                    
                    # Verify if there is already a vulnerability with the same ID to avoid duplicates
                    existing_vuln = any(vuln['id'] == vuln_id for vuln in vulnerabilities)
                    if not existing_vuln:
                        vuln_data = {
                            "id": vuln_id,
                            "title": title,
                            "severity": {
                                "score": severity,
                                "type": "text"
                            },
                            "description": description,
                            "references": [{"url": f"https://security.snyk.io{vuln_link}" if 'vuln_link' in locals() else url}],
                            "aliases": []
                        }
                        vulnerabilities.append(vuln_data)
            
            result = {
                "version": version,
                "vulnerabilities": vulnerabilities,
                "source": "Snyk Public Database",
                "coverage_status": "partial",
                "coverage_error": "Snyk public HTML coverage cannot be verified.",
            }
            
            # Store result in cache
            snyk_cache.set(cache_key, result)
            return result
        elif response.status_code == 404:
            result = {
                "version": version,
                "error": "Snyk public page not found; vulnerability coverage cannot be verified.",
            }
            snyk_cache.set(cache_key, result)
            return result
        else:
            result = {
                "version": version,
                "error": f"❌ Error consulting public Snyk database: {response.status_code}"
            }
            snyk_cache.set(cache_key, result)
            return result
    
    except requests.RequestException as e:
        result = {
            "version": version,
            "error": f"❌ Network error consulting public Snyk database: {str(e)}"
        }
        snyk_cache.set(cache_key, result)
        return result
    except Exception as e:
        result = {
            "version": version,
            "error": f"❌ Unexpected error consulting public Snyk database: {str(e)}"
        }
        snyk_cache.set(cache_key, result)
        return result


def extract_severity(vuln_data: Dict[str, Any]):
    """Derive a base score from supported CVSS vectors without discarding them."""
    from cvss import CVSS2, CVSS3, CVSS4, CVSSError

    severities = vuln_data.get("severity", [])
    parsed = []
    if isinstance(severities, list):
        for item in severities:
            if not isinstance(item, dict) or not isinstance(item.get("score"), str):
                continue
            vector = item["score"]
            kind = item.get("type")
            try:
                if kind == "CVSS_V4" and vector.startswith("CVSS:4.0/"):
                    score = CVSS4(vector).scores()[0]
                elif kind == "CVSS_V3" and vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
                    score = CVSS3(vector).scores()[0]
                elif kind == "CVSS_V2" and not vector.startswith("CVSS:"):
                    score = CVSS2(vector).scores()[0]
                else:
                    continue
            except CVSSError:
                continue
            parsed.append({"type": kind, "score": float(score), "vector": vector})
    if parsed:
        return max(parsed, key=lambda item: item["score"])
    database_specific = vuln_data.get("database_specific")
    if isinstance(database_specific, dict):
        severity = database_specific.get("severity")
        if isinstance(severity, str) and severity.lower() in ("critical", "high", "medium", "low"):
            return severity.lower()
    return "UNKNOWN"


def resolve_package_version(lib: str, version: str) -> str:
    """Validate an exact pin; the subsequent pip operation verifies availability."""
    from core.requirements import parse_pinned_requirements

    parsed = parse_pinned_requirements(f"{lib}=={version}")
    if len(parsed) != 1:
        raise ValueError("Exactly one package version is required.")
    return parsed[0][1]

def get_dependency_tree(lib_with_version: str) -> List[str]:
    """Download the package and extract its dependencies (without installing it)."""
    if "==" not in lib_with_version:
        print("⚠️  The format must be name==version (e.g: django==3.0)")
        return []

    # Sanitize inputs
    lib_with_version = sanitize_input(lib_with_version)
    try:
        lib, version = lib_with_version.split("==")
    except ValueError:
        print("⚠️  The format must be name==version (e.g: django==3.0)")
        return []

    # Use the unified version resolution function
    resolved_version = resolve_package_version(lib, version)
    
    # If the resolved version is different from the requested version, show a warning
    if resolved_version != version:
        print(f"⚠️  Showing dependencies for {lib}=={resolved_version} (resolved version) instead of {lib}=={version} (requested version)")
    
    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            # Validate that lib and version are safe
            if not lib or not resolved_version:
                raise ValueError("Invalid library name or version")
            
            # Try to download the package with the resolved version
            result = subprocess.run(
                ["pip", "download", f"{lib}=={resolved_version}", "--no-deps", "-d", tmpdir],
                capture_output=True,
                text=True,
                timeout=300
            )
            
            if result.returncode != 0:
                raise RuntimeError(f"Could not download {lib}=={resolved_version}: {result.stderr.strip()}")
            else:
                # Add a separator line for consistency
                print("")
            
            # Search for the downloaded file
            files = os.listdir(tmpdir)
            if not files:
                raise RuntimeError(f"No distribution was downloaded for {lib}=={resolved_version}.")

            pkg_path = os.path.join(tmpdir, files[0])
            # Determine the package type and use the appropriate pkginfo class
            try:
                if pkg_path.endswith(".whl"):
                    meta = pkginfo.Wheel(pkg_path)
                elif pkg_path.endswith(".tar.gz") or pkg_path.endswith(".tar.bz2") or pkg_path.endswith(".zip") or pkg_path.endswith(".tar.xz"):
                    meta = pkginfo.SDist(pkg_path)
                elif pkg_path.endswith(".egg"):
                    meta = pkginfo.BDist(pkg_path)
                elif pkg_path.endswith(".rpm"):
                    # Support for RPM packages (if pkginfo supports it)
                    try:
                        meta = pkginfo.BDist(pkg_path)
                    except:
                        meta = pkginfo.SDist(pkg_path)
                else:
                    # More robust detection based on extension
                    if ".tar." in pkg_path or pkg_path.endswith(".zip"):
                        meta = pkginfo.SDist(pkg_path)
                    elif ".egg" in pkg_path:
                        meta = pkginfo.BDist(pkg_path)
                    elif pkg_path.endswith(".rpm"):
                        # Support for RPM packages (if pkginfo supports it)
                        try:
                            meta = pkginfo.BDist(pkg_path)
                        except:
                            meta = pkginfo.SDist(pkg_path)
                    else:
                        # Default to SDist
                        meta = pkginfo.SDist(pkg_path)
            except Exception as e:
                raise RuntimeError(f"Error reading the package: {e}") from e

            requires = meta.requires_dist or []
            print(f"\n📦 Dependencies of {lib}=={resolved_version}:")
            for req in requires:
                print(f"  ➤ {req}")
            return requires
        except subprocess.CalledProcessError as e:
            print(f"❌ Error downloading the package: {e.stderr.decode()}")
            return []

def get_resolved_dependency_tree(lib_with_version: str) -> Dict[str, Dict[str, Any]]:
    """Gets the resolved dependency tree for a given package.
    
    This function uses the unified version resolution logic
    to ensure consistency with other system functions.
    """
    if "==" not in lib_with_version:
        print("⚠️  The format must be name==version (e.g: django==3.0)")
        return {}

    # Sanitize inputs
    lib_with_version = sanitize_input(lib_with_version)
    try:
        lib, version = lib_with_version.split("==")
    except ValueError:
        print("⚠️  The format must be name==version (e.g: django==3.0)")
        return {}

    # Use the unified version resolution function
    resolved_version = resolve_package_version(lib, version)
    
    # If the resolved version is different from the requested one, show a warning
    if resolved_version != version:
        print(f"⚠️  Resolving dependencies for {lib}=={resolved_version} (resolved version) instead of {lib}=={version} (requested version)")
    
    print(f"\n🔎 Resolving dependency tree of {lib}=={resolved_version}...\n")

    with tempfile.TemporaryDirectory() as tmpdir:
        venv_path = os.path.join(tmpdir, "venv")
        report_path = os.path.join(tmpdir, "resolved.json")

        subprocess.run([sys.executable, "-m", "venv", venv_path], check=True, timeout=300)
        # Compatibilidad multiplataforma para la ruta de pip
        if os.name == "nt":  # Windows
            pip_path = os.path.join(venv_path, "Scripts", "pip.exe")
        else:  # Unix/Linux/macOS
            pip_path = os.path.join(venv_path, "bin", "pip")

        try:
            # Ya se sanitizó la entrada antes de dividirla, reconstruir el string con los valores originales
            sanitized_lib = sanitize_input(lib)
            sanitized_version = sanitize_input(resolved_version)
            package_spec = f"{sanitized_lib}=={sanitized_version}"
            
            subprocess.run(
                [pip_path, "install", package_spec, "--dry-run", "--report", report_path],
                check=True,
                capture_output=True,
                timeout=300
            )
        except subprocess.TimeoutExpired:
            print("❌ pip install --dry-run timed out after 300 seconds.")
            return {}
        except subprocess.CalledProcessError as e:
            print("❌ pip error:", e.stderr.decode())
            return {}

        if not os.path.exists(report_path):
            print("❌ Could not find the resolved.json file.")
            return {}

        with open(report_path) as f:
            data = json.load(f)

        resolved_deps = {}
        installs = data.get("install", [])
        for pkg in installs:
            meta = pkg.get("metadata", {})
            name = meta.get("name", "").strip()
            version = meta.get("version", "").strip()

            if not name or not version:
                continue

            # Saltar el paquete raíz
            if name.lower() == lib.lower() and version == resolved_version:
                continue

            resolved_deps[name] = {"version": version}

        return resolved_deps

def scan_vulns_from_resolved_tree(lib_with_version: str) -> Dict[str, Dict[str, Any]]:
    """Scans vulnerabilities in the resolved dependency tree for a given package.
    
    This function uses the unified version resolution logic
    to ensure consistency with other system functions.
    """
    if "==" not in lib_with_version:
        print("⚠️  The format must be name==version (e.g: django==3.0)")
        return {}

    # Sanitize inputs
    lib_with_version = sanitize_input(lib_with_version)
    try:
        lib, version = lib_with_version.split("==")
    except ValueError:
        print("⚠️  The format must be name==version (e.g: django==3.0)")
        return {}

    # Use the unified version resolution function
    resolved_version = resolve_package_version(lib, version)
    
    # If the resolved version is different from the requested one, show a warning
    if resolved_version != version:
        print(f"⚠️  Scanning vulnerabilities for {lib}=={resolved_version} (resolved version) instead of {lib}=={version} (requested version)")
    
    print(f"\n🔎 Resolving dependency tree of {lib}=={resolved_version}...\n")

    with tempfile.TemporaryDirectory() as tmpdir:
        venv_path = os.path.join(tmpdir, "venv")
        report_path = os.path.join(tmpdir, "resolved.json")

        subprocess.run([sys.executable, "-m", "venv", venv_path], check=True, timeout=300)
        # Multiplatform pip path compatibility
        if os.name == "nt":  # Windows
            pip_path = os.path.join(venv_path, "Scripts", "pip.exe")
        else:  # Unix/Linux/macOS
            pip_path = os.path.join(venv_path, "bin", "pip")

        try:
            # The input was sanitized before splitting, rebuild the string with the original values
            sanitized_lib = sanitize_input(lib)
            sanitized_version = sanitize_input(resolved_version)
            package_spec = f"{sanitized_lib}=={sanitized_version}"
            
            subprocess.run(
                [pip_path, "install", package_spec, "--dry-run", "--report", report_path],
                check=True,
                capture_output=True,
                timeout=300
            )
        except subprocess.TimeoutExpired:
            print("❌ pip install --dry-run timed out after 300 seconds.")
            return {}
        except subprocess.CalledProcessError as e:
            print("❌ pip error:", e.stderr.decode())
            return {}

        if not os.path.exists(report_path):
            print("❌ Could not find the resolved.json file.")
            return {}

        with open(report_path, encoding='utf-8') as f:
            data = json.load(f)

        resolved_libs = []
        installs = data.get("install", [])
        for pkg in installs:
            meta = pkg.get("metadata", {})
            name = meta.get("name", "").strip()
            version = meta.get("version", "").strip()

            if not name or not version:
                continue

            # Skip the root package
            if name.lower() == lib.lower() and version == resolved_version:
                continue

            resolved_libs.append(f"{name}=={version}")

    # Now scan vulnerab ilities with scan_specific_libs
    if resolved_libs:
        print("\n🛡️ Scanning vulnerabilities in resolved dependencies...\n")
        return scan_specific_libs(resolved_libs)
    else:
        print("\n⚠️  No dependencies found to scan.")
        return {}

    return {}
    # The resolved.json file is automatically deleted when exiting the with tempfile.TemporaryDirectory() block

def extract_dependency_list(lib_with_version: str) -> List[str]:
    """
    Returns the list of declared dependencies (unresolved) for a library.
    Uses the same reliable method as get_dependency_tree.
    """
    if "==" not in lib_with_version:
        print("⚠️  The format must be name==version (e.g: django==3.0)")
        return []

    # Sanitize inputs
    lib_with_version = sanitize_input(lib_with_version)
    lib, version = lib_with_version.split("==")
    
    # Use the unified version resolution function
    resolved_version = resolve_package_version(lib, version)
    
    # If the resolved version is different from the requested one, show a warning
    if resolved_version != version:
        print(f"⚠️  Searching dependencies for {lib}=={resolved_version} (resolved version) instead of {lib}=={version} (requested version)")
    
    print(f"🔍 Searching dependencies for {lib}=={resolved_version}...")

    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            # Validate that lib and version are safe
            if not lib or not resolved_version:
                raise ValueError("Invalid library name or version")
            # Use the same method as get_dependency_tree
            result = subprocess.run(
                ["pip", "download", f"{lib}=={resolved_version}", "--no-deps", "-d", tmpdir],
                capture_output=True,
                text=True,
                timeout=300
            )
            
            if result.returncode != 0:
                raise RuntimeError(f"Could not download {lib}=={resolved_version}: {result.stderr.strip()}")
                
            # Search for the downloaded file
            files = os.listdir(tmpdir)
            if not files:
                raise RuntimeError(f"No distribution was downloaded for {lib}=={resolved_version}.")

            pkg_path = os.path.join(tmpdir, files[0])
            requires = []
            
            # Use the same metadata extraction method as get_dependency_tree
            try:
                if pkg_path.endswith(".whl"):
                    meta = pkginfo.Wheel(pkg_path)
                elif pkg_path.endswith(".tar.gz") or pkg_path.endswith(".tar.bz2") or pkg_path.endswith(".zip") or pkg_path.endswith(".tar.xz"):
                    meta = pkginfo.SDist(pkg_path)
                elif pkg_path.endswith(".egg"):
                    meta = pkginfo.BDist(pkg_path)
                elif pkg_path.endswith(".rpm"):
                    # Support for RPM packages (if pkginfo supports it)
                    try:
                        meta = pkginfo.BDist(pkg_path)
                    except:
                        meta = pkginfo.SDist(pkg_path)
                else:
                    # More robust detection based on extension
                    if ".tar." in pkg_path or pkg_path.endswith(".zip"):
                        meta = pkginfo.SDist(pkg_path)
                    elif ".egg" in pkg_path:
                        meta = pkginfo.BDist(pkg_path)
                    elif pkg_path.endswith(".rpm"):
                        # Support for RPM packages (if pkginfo supports it)
                        try:
                            meta = pkginfo.BDist(pkg_path)
                        except:
                            meta = pkginfo.SDist(pkg_path)
                    else:
                        # Default to SDist
                        meta = pkginfo.SDist(pkg_path)
                
                requires = meta.requires_dist or []
                
            except Exception as e:
                raise RuntimeError(f"Could not extract metadata from package: {e}") from e
            
            # Parse the dependencies to extract only the package names
            parsed_deps = []
            for req in requires:
                if not req or req.isspace():
                    continue
                # Remove comments and spaces
                req = req.split('#')[0].strip()
                # Extract only the package name (before any [,(,=,<,>,~,!,;])
                pkg_name = re.split(r'[\[\]()=<>~!;]', req)[0].strip()
                if pkg_name and pkg_name not in parsed_deps:
                    parsed_deps.append(pkg_name)
            
            print(f"✅ Found {len(parsed_deps)} dependencies for {lib}=={resolved_version}")
            if parsed_deps:
                print(f"   → Dependencies: {', '.join(parsed_deps)}")
            return parsed_deps

        except (OSError, subprocess.TimeoutExpired) as e:
            raise RuntimeError(f"Could not process {lib}=={resolved_version}: {e}") from e

import os
import subprocess
import json
import requests
import time
from functools import lru_cache
from typing import Any, Dict, List, Optional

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
from .installed_packages import get_installed_libraries, get_installed_version
from .osv_parser import extract_severity, parse_osv_response


# Instancia global de caché para OSV
osv_cache = SimpleCache('osv', max_size=1000, persist=True)

# Instancia global de caché para NVD
nvd_cache = SimpleCache('nvd', max_size=1000, persist=True)

# Instancia global de caché para Snyk
snyk_cache = SimpleCache('snyk', max_size=1000, persist=True)

from .utils import sanitize_input, sanitize_package_name, sanitize_version, sanitize_file_path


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

def osv_vuln_check(lib: str, version: str, ecosystem: str = "PyPI", *, use_cache: bool = True) -> Dict[str, Any]:
    """Consult real vulnerabilities in OSV.dev for a library with cache."""
    if ecosystem not in ("PyPI", "Packagist"):
        raise ValueError("Unsupported OSV ecosystem.")
    # Create cache key
    cache_key = f"{lib}:{version}" if ecosystem == "PyPI" else f"{ecosystem}:{lib}:{version}"
    
    # Verify if we have a result in cache
    cached_result = osv_cache.get(cache_key) if use_cache else None
    if cached_result is not None:
        print(f"  🔄 Using cached result for {lib}=={version}")
        return cached_result
    
    try:
        payload = {
            "package": {
                "name": lib,
                "ecosystem": ecosystem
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
            if use_cache:
                osv_cache.set(cache_key, result)
            return result
        
        # For other non-specific error codes
        response.raise_for_status()
        data = response.json()

        result = parse_osv_response(data, version)
        if "error" in result:
            return result

        # Store result in cache
        if use_cache:
            osv_cache.set(cache_key, result)
        return result

    except requests.RequestException as e:
        result = {
            "version": version,
            "error": f"❌ Network error consulting OSV: {str(e)}"
        }
        if use_cache:
            osv_cache.set(cache_key, result)
        return result
    except json.JSONDecodeError as e:
        result = {
            "version": version,
            "error": f"❌ Error processing OSV response: Invalid JSON format"
        }
        if use_cache:
            osv_cache.set(cache_key, result)
        return result
    except Exception as e:
        return {
            "version": version,
            "error": f"❌ Unexpected error consulting OSV: {str(e)}"
        }


def scan_composer_packages(packages: List[Dict[str, str]]) -> Dict[str, Dict[str, Any]]:
    """Query OSV for Composer releases without treating branches as verified."""
    from core.composer import is_composer_release

    results = {}
    for package in packages:
        name, version = package["name"], package["version"]
        if is_composer_release(version):
            result = osv_vuln_check(name, version, ecosystem="Packagist")
        else:
            result = {
                "version": version, "vulnerabilities": [],
                "coverage_status": "skipped",
                "coverage_error": "Development or unsupported Composer versions cannot be verified by release.",
            }
        results[name] = {**result, "ecosystem": "composer", "scope": package["scope"]}
    return results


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
            if cve.get("vulnStatus") == "Rejected":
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


def snyk_vuln_check(lib: str, version: str, api_token: Optional[str] = None, *, use_cache: bool = True) -> Dict[str, Any]:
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
                verdict_unclear = data["ok"] == bool(data["issues"]["vulnerabilities"])
                if incomplete or verdict_unclear:
                    result["coverage_status"] = "partial"
                    result["coverage_error"] = (
                        ("Some Snyk findings could not be attributed to this package version. " if incomplete else "")
                        + ("Snyk's verdict does not confirm vulnerability coverage." if verdict_unclear else "")
                    ).strip()
                return result
            return {"version": version, "error": f"Error consulting Snyk API: HTTP {response.status_code}"}
        except requests.RequestException as e:
            return {"version": version, "error": f"Network error consulting Snyk API: {e}"}
        except ValueError:
            return {"version": version, "error": "Snyk API returned invalid JSON."}
    if use_cache:
        return snyk_public_vuln_check(lib, version)
    return snyk_public_vuln_check(lib, version, use_cache=False)

def snyk_public_vuln_check(lib: str, version: str, *, use_cache: bool = True) -> Dict[str, Any]:
    """Consult Snyk's public HTML without assuming it gives complete coverage."""
    from urllib.parse import quote

    cache_key = f"{lib}:{version}:public:v2"
    cached_result = snyk_cache.get(cache_key) if use_cache else None
    if cached_result is not None:
        if "error" in cached_result:
            return cached_result
        return {
            **cached_result,
            "coverage_status": "partial",
            "coverage_error": "Snyk public HTML coverage cannot be verified.",
        }

    url = f"https://security.snyk.io/package/pip/{quote(lib, safe='')}/{quote(version, safe='')}"
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    try:
        response = provider_request("get", url, headers=headers)
    except requests.RequestException as exc:
        return {"version": version, "error": f"Network error consulting public Snyk database: {exc}"}
    if response.status_code == 404:
        return {"version": version, "error": "Snyk public page not found; vulnerability coverage cannot be verified."}
    if response.status_code != 200:
        return {"version": version, "error": f"Error consulting public Snyk database: {response.status_code}"}

    from .snyk_public import parse_public_findings

    return {
        "version": version,
        "vulnerabilities": parse_public_findings(response.text),
        "source": "Snyk Public Database",
        "coverage_status": "partial",
        "coverage_error": "Snyk public HTML coverage cannot be verified.",
    }


def resolve_package_version(lib: str, version: str) -> str:
    """Validate an exact pin; the subsequent pip operation verifies availability."""
    from core.requirements import parse_pinned_requirements

    parsed = parse_pinned_requirements(f"{lib}=={version}")
    if len(parsed) != 1:
        raise ValueError("Exactly one package version is required.")
    return parsed[0][1]

def get_dependency_tree(lib_with_version: str, *, allow_unsafe_build: bool = False) -> List[str]:
    """Return declared requirements from the verified root artifact."""
    from .dependencies import describe_artifact, resolve_dependencies

    result = resolve_dependencies(lib_with_version, include_transitive=False, allow_unsafe_build=allow_unsafe_build)
    print(f"Requested: {result.requested_name}=={result.requested_version}")
    print(f"Resolved: {describe_artifact(result.root)}")
    for requirement in result.requirements:
        print(f"  ➤ {requirement}")
    return list(result.requirements)

def get_resolved_dependency_tree(lib_with_version: str, *, allow_unsafe_build: bool = False) -> Dict[str, Dict[str, Any]]:
    """Return resolved dependencies using the shared resolver."""
    from .dependencies import describe_artifact, resolve_dependencies

    result = resolve_dependencies(lib_with_version, allow_unsafe_build=allow_unsafe_build)
    print(f"Requested: {result.requested_name}=={result.requested_version}")
    print(f"Resolved: {describe_artifact(result.root)}")
    return {item.name: {"version": item.version, "source": item.source, "sha256": item.sha256}
            for item in result.dependencies}

def scan_vulns_from_resolved_tree(lib_with_version: str, *, allow_unsafe_build: bool = False) -> Dict[str, Dict[str, Any]]:
    """Scan resolved dependencies; the root remains excluded for compatibility."""
    resolved = get_resolved_dependency_tree(lib_with_version, allow_unsafe_build=allow_unsafe_build)
    if not resolved:
        print("\n⚠️  No dependencies found to scan.")
        return {}
    return scan_specific_libs([f"{name}=={item['version']}" for name, item in resolved.items()])

def extract_dependency_list(lib_with_version: str, *, allow_unsafe_build: bool = False) -> List[str]:
    """Return names of declared dependencies from the verified root artifact."""
    from .dependencies import declared_dependency_names, describe_artifact, resolve_dependencies

    result = resolve_dependencies(lib_with_version, include_transitive=False, allow_unsafe_build=allow_unsafe_build)
    dependencies = declared_dependency_names(result)
    print(f"Requested: {result.requested_name}=={result.requested_version}")
    print(f"Resolved: {describe_artifact(result.root)}")
    print(f"Found {len(dependencies)} declared dependencies.")
    return dependencies

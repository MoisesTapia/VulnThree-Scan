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
import nvdlib
from bs4 import BeautifulSoup

# Importar la configuración
try:
    from .config import config
except ImportError:
    # Fallback for when running from outside the package
    from config import config

# Importar el mapeador de CPE si existe
try:
    from .cpe_mapper import map_package_to_cpe, search_cve_by_cpe
    CPE_MAPPER_AVAILABLE = True
except ImportError:
    try:
        # Fallback for when running from outside the package
        from cpe_mapper import map_package_to_cpe, search_cve_by_cpe
        CPE_MAPPER_AVAILABLE = True
    except ImportError:
        CPE_MAPPER_AVAILABLE = False
        print("⚠️ The cpe_mapper module was not found. Using keyword search as a fallback..")

OSV_API_URL = "https://api.osv.dev/v1/query"


class SimpleCache:
    """Una clase de caché mejorada con persistencia para almacenar resultados de consultas de vulnerabilidades."""
    def __init__(self, name, max_size=1000, persist=True):
        self.name = name
        self.cache = {}
        self.max_size = max_size
        self.persist = persist
        self.access_times = {}  # Para LRU
        self.access_count = {}  # Para LFU
        
        # Cargar caché desde archivo si persistencia está activada
        if self.persist:
            self._load_cache()
    
    def get(self, key):
        """Obtiene un valor del caché si existe, actualizando estadísticas de acceso."""
        if key in self.cache:
            # Actualizar estadísticas para LRU
            self.access_times[key] = time.time()
            # Actualizar estadísticas para LFU
            self.access_count[key] = self.access_count.get(key, 0) + 1
            return self.cache[key]
        return None
    
    def set(self, key, value):
        """Almacena un valor en el caché usando algoritmo LRU y guarda en disco si persistencia está activada."""
        import time
        
        # Actualizar estadísticas de acceso
        self.access_times[key] = time.time()
        self.access_count[key] = self.access_count.get(key, 0) + 1
        
        # Si el caché está lleno, eliminar la entrada menos recientemente usada (LRU)
        if len(self.cache) >= self.max_size:
            # Encontrar la clave con el tiempo de acceso más antiguo
            lru_key = min(self.access_times, key=self.access_times.get)
            del self.cache[lru_key]
            del self.access_times[lru_key]
            if lru_key in self.access_count:
                del self.access_count[lru_key]
        
        self.cache[key] = value
        
        # Guardar caché en archivo si persistencia está activada
        if self.persist:
            self._save_cache()
    
    def _get_cache_file_path(self):
        """Obtiene la ruta del archivo de caché."""
        import os
        cache_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), '.cache')
        if not os.path.exists(cache_dir):
            os.makedirs(cache_dir)
        return os.path.join(cache_dir, f'{self.name}_cache.json')
    
    def _load_cache(self):
        """Carga el caché desde un archivo."""
        import os
        import json
        try:
            cache_file = self._get_cache_file_path()
            if os.path.exists(cache_file):
                with open(cache_file, 'r') as f:
                    data = json.load(f)
                    self.cache = data.get('cache', {})
                    self.access_times = data.get('access_times', {})
                    self.access_count = data.get('access_count', {})
                    # Convertir claves de tiempo a float si son strings
                    self.access_times = {k: float(v) if isinstance(v, str) else v 
                                       for k, v in self.access_times.items()}
        except Exception as e:
            print(f"⚠️  Error cargando caché {self.name}: {e}")
            self.cache = {}
            self.access_times = {}
            self.access_count = {}
    
    def _save_cache(self):
        """Guarda el caché en un archivo."""
        import json
        try:
            cache_file = self._get_cache_file_path()
            data = {
                'cache': self.cache,
                'access_times': self.access_times,
                'access_count': self.access_count
            }
            with open(cache_file, 'w') as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            print(f"⚠️  Error saving cache {self.name}: {e}")
    
    def clear(self):
        """Limpia el caché y elimina el archivo de persistencia."""
        import os
        self.cache.clear()
        self.access_times.clear()
        self.access_count.clear()
        if self.persist:
            try:
                cache_file = self._get_cache_file_path()
                if os.path.exists(cache_file):
                    os.remove(cache_file)
            except Exception as e:
                print(f"⚠️  Error clearing cache {self.name}: {e}")
    
    def stats(self):
        """Devuelve estadísticas del caché."""
        return {
            'size': len(self.cache),
            'max_size': self.max_size,
            'hit_rate': 0.0,  # Implementar si se desea
            'access_count': sum(self.access_count.values())
        }

# Instancia global de caché para OSV
osv_cache = SimpleCache('osv', max_size=1000, persist=True)

# Instancia global de caché para NVD
nvd_cache = SimpleCache('nvd', max_size=1000, persist=True)

# Instancia global de caché para Snyk
snyk_cache = SimpleCache('snyk', max_size=1000, persist=True)

def sanitize_input(input_str):
    """Sanitiza las entradas para prevenir inyecciones de comandos."""
    if not isinstance(input_str, str):
        raise ValueError("Input must be a string")
    
    # Eliminar caracteres peligrosos (mantener = para versiones)
    dangerous_chars = [';', '&', '|', '`', '$', '(', ')', '{', '}', '[', ']', '<', '>', '\\', '*', '?', '"', "'", '!', '~', '#', '%', '^']
    for char in dangerous_chars:
        input_str = input_str.replace(char, '')
    
    # Limitar la longitud
    input_str = input_str[:100]
    
    # Validar que solo contenga caracteres seguros para nombres de paquetes y versiones
    import re
    if not re.match(r'^[a-zA-Z0-9_.=-]+$', input_str):
        # Si contiene caracteres no permitidos después de la sanitización, devolver cadena vacía
        return ''
    
    return input_str

def get_installed_libraries():
    output = subprocess.check_output(["pip", "freeze"]).decode()
    libraries = [line.strip() for line in output.splitlines() if "==" in line]
    # Sanitizar los nombres de las librerías
    sanitized_libs = []
    for lib in libraries:
        lib_name = lib.split("==")[0]
        sanitized_name = sanitize_input(lib_name)
        if sanitized_name:  # Solo agregar si la sanitización no resulta en cadena vacía
            sanitized_libs.append(sanitized_name)
    return sanitized_libs

def scan_specific_libs(lib_list):
    """Escanea una lista de librerías en formato nombre==version con validación robusta."""
    results = {}

    for entry in lib_list:
        if "==" not in entry:
            print(f"⚠️  No version was specified for '{entry}'. Use the format name==version (eg: flask==2.2.5)")
            continue

        parts = entry.split("==")
        if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
            print(f"⚠️  Invalid entry '{entry}'. Make sure to use the format name==version (eg: flask==2.2.5)")
            continue

        lib, version = parts
        results[lib] = osv_vuln_check(lib.strip(), version.strip())

    return results

def scan_from_requirements(file_path):
    # Sanitizar la ruta del archivo
    file_path = sanitize_input(file_path)
    return _scan_from_requirements_internal(file_path)

def _scan_from_requirements_internal(file_path):
    # This function does the actual work without sanitizing the file path
    # It's used when we already have a valid file path that shouldn't be sanitized
    
    # Forzar extensión .txt si no la tiene
    if not file_path.endswith(".txt"):
        print(f"ℹ️  Adding '.txt' extension to the file: {file_path}")
        file_path += ".txt"

    # Verify file exists
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"❌ The file '{file_path}' does not exist.")
    
    # Verify file size (protection against DoS)
    file_size = os.path.getsize(file_path)
    if file_size > 10 * 1024 * 1024:  # 10 MB limit
        raise ValueError(f"❌ The file '{file_path}' is too large ({file_size} bytes). Limit: 10MB.")
    
    # Verify read permissions
    if not os.access(file_path, os.R_OK):
        raise PermissionError(f"❌ No read permissions for the file '{file_path}'.")

    results = {}
    total_valid = 0
    total_skipped = 0
    line_number = 0

    with open(file_path, "r", encoding='utf-8') as f:
        for line in f:
            line_number += 1
            line = line.strip()
            
            # Skip empty lines and comments
            if not line or line.startswith("#"):
                continue
            
            # Protection against excessively long lines
            if len(line) > 1000:
                print(f"⚠️  Line {line_number} too long, skipping: {line[:50]}...")
                total_skipped += 1
                continue

            # Improved validation with more strict regular expression
            match = re.match(r"^([a-zA-Z0-9][a-zA-Z0-9_.-]*[a-zA-Z0-9]|[a-zA-Z0-9])==([0-9]+(?:\.[0-9]+)*(?:[a-zA-Z0-9.-]*))$", line)
            if match:
                lib, version = match.groups()
                
                # Additional validations
                if len(lib) > 100 or len(version) > 50:
                    print(f"⚠️  Line {line_number}: Name or version too long, skipping: {line}")
                    total_skipped += 1
                    continue
                
                # Sanitize inputs
                lib = sanitize_input(lib)
                version = sanitize_input(version)
                
                print(f"📦 Scanning: {lib}=={version}")
                results[lib] = osv_vuln_check(lib, version)
                total_valid += 1
            else:
                print(f"⚠️  Line {line_number} invalid, skipping: {line}")
                total_skipped += 1

    # 🧮 Summary
    print(f"\n📊 Scan completed: {total_valid} libraries valid ✅ / {total_skipped} lines skipped ⚠️\n")
    return results

def get_installed_version(package_name):
    # Sanitizar el nombre del paquete
    package_name = sanitize_input(package_name)
    
    try:
        # Validar que el nombre del paquete sea seguro
        if not package_name:
            return "unknown"
        output = subprocess.check_output(["pip", "show", package_name]).decode()
        for line in output.splitlines():
            if line.startswith("Version:"):
                return line.split(":", 1)[1].strip()
    except subprocess.CalledProcessError:
        return "unknown"
    return "unknown"

def osv_vuln_check(lib, version):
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
        response = requests.post(OSV_API_URL, json=payload)
        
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
                "error": "🔥 Error internal server of OSV. Please try again later"
            }
            # Store result in cache
            osv_cache.set(cache_key, result)
            return result
        
        # For other non-specific error codes
        response.raise_for_status()
        data = response.json()

        vulns = data.get("vulns", [])
        if not vulns:
            result = {
                "version": version,
                "vulnerabilities": []
            }
            # Store result in cache
            osv_cache.set(cache_key, result)
            return result

        result = {
            "version": version,
            "vulnerabilities": [
                {
                    "id": v.get("id"),
                    "summary": v.get("summary"),
                    "details": v.get("details"),
                    "severity": extract_severity(v),
                    "references": v.get("references", []),
                    "aliases": v.get("aliases", [])
                }
                for v in vulns
            ]
        }

        # Store result in cache
        osv_cache.set(cache_key, result)
        return result

    except requests.RequestException as e:
        result = {
            "version": version,
            "error": f"❌ Error of the network consulting OSV: {str(e)}"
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
            "error": f"❌ Error unexpected consulting OSV: {str(e)}"
        }


def nvd_vuln_check(lib, version, api_key=None):
    """Consult real vulnerabilities in NVD for a library with cache."""
    # Create cache key
    cache_key = f"{lib}:{version}"
    
    # Verify if we have a result in cache
    cached_result = nvd_cache.get(cache_key)
    if cached_result is not None:
        print(f"  🔄 Using cached result for {lib}=={version}")
        return cached_result
    
    # Use the API key from the configuration if not provided
    if api_key is None:
        api_key = config.get_nvd_api_key()
    
    try:
        # Try to map the package name to CPE if the mapper is available
        cpe_name = None
        if CPE_MAPPER_AVAILABLE:
            cpe_name = map_package_to_cpe(lib)
        
        # If we have a CPE, use it to search for CVEs
        if cpe_name:
            print(f"  🎯 Using CPE {cpe_name} to search for vulnerabilities")
            cve_data = search_cve_by_cpe(cpe_name, api_key)
            
            if cve_data and "vulnerabilities" in cve_data:
                # Process the found vulnerabilities
                vulnerabilities = []
                for vuln in cve_data["vulnerabilities"]:
                    cve = vuln.get("cve", {})
                    vuln_data = {
                        "id": cve.get("id", "N/A"),
                        "summary": cve.get("descriptions", [{}])[0].get("value", "No description available"),
                        "details": cve.get("descriptions", [{}])[0].get("value", "No details available"),
                        "severity": {},
                        "references": [],
                        "aliases": []
                    }
                    
                    # Extract severity if available
                    if "metrics" in cve:
                        metrics = cve["metrics"]
                        if "cvssMetricV31" in metrics and metrics["cvssMetricV31"]:
                            cvss = metrics["cvssMetricV31"][0]["cvssData"]
                            vuln_data["severity"] = {
                                "score": cvss.get("baseScore", "N/A"),
                                "type": "CVSS v3.1"
                            }
                        elif "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
                            cvss = metrics["cvssMetricV2"][0]["cvssData"]
                            vuln_data["severity"] = {
                                "score": cvss.get("baseScore", "N/A"),
                                "type": "CVSS v2"
                            }
                    
                    # Extract references if available
                    if "references" in cve:
                        vuln_data["references"] = [{"url": ref["url"]} for ref in cve["references"]]
                    
                    # Extract aliases (CVE IDs) if available
                    if "cveTags" in cve:
                        vuln_data["aliases"] = [tag.get("cveId", "N/A") for tag in cve["cveTags"]]
                    
                    vulnerabilities.append(vuln_data)
                
                result = {
                    "version": version,
                    "vulnerabilities": vulnerabilities
                }
                
                # Store result in cache
                nvd_cache.set(cache_key, result)
                return result
        
        # Fallback: Search vulnerabilities using nvdlib with keyword search
        print(f"  🔍 Using keyword search for {lib} {version}")
        cves = nvdlib.searchCVE(keywordSearch=f"{lib} {version}",
                               noRejected=True,
                               limit=100,
                               key=api_key,
                               delay=6 if not api_key else 0.6)  # Delay mayor sin API key
        
        if not cves:
            result = {
                "version": version,
                "vulnerabilities": []
            }
            # Store result in cache
            nvd_cache.set(cache_key, result)
            return result
        
        # Process the found vulnerabilities
        vulnerabilities = []
        for cve in cves:
            # Verify if this vulnerability affects the specific version
            # This is a simplification, in a more complete implementation
            # it should do a more precise mapping of CPE
            if cve.v31score or cve.v2score:
                vuln = {
                    "id": cve.id,
                    "summary": cve.descriptions[0].value if cve.descriptions else "No description available",
                    "details": cve.descriptions[0].value if cve.descriptions else "No details available",
                    "severity": {
                        "score": cve.v31score or cve.v2score,
                        "type": "CVSS v3.1" if cve.v31score else "CVSS v2"
                    },
                    "references": [{"url": ref.url} for ref in cve.references] if cve.references else [],
                    "aliases": []
                }
                vulnerabilities.append(vuln)
        
        result = {
            "version": version,
            "vulnerabilities": vulnerabilities
        }
        
        # Store result in cache
        nvd_cache.set(cache_key, result)
        return result
    
    except Exception as e:
        result = {
            "version": version,
            "error": f"❌ Error consultando NVD: {str(e)}"
        }
        nvd_cache.set(cache_key, result)
        return result


def snyk_vuln_check(lib, version, api_token=None):
    """Consult real vulnerabilities in Snyk for a library with cache."""
    # Create cache key
    cache_key = f"{lib}:{version}"
    
    # Verify if we have a result in cache
    cached_result = snyk_cache.get(cache_key)
    if cached_result is not None:
        print(f"  🔄 Using cached result for {lib}=={version}")
        return cached_result
    
    # Use the API key from the configuration if not provided
    if api_token is None:
        api_token = config.get_snyk_api_key()
    
    # If an API key is provided, use the Snyk API
    if api_token:
        try:
            # Headers for the request to the Snyk API
            headers = {
                "Authorization": f"token {api_token}",
                "Content-Type": "application/json"
            }
            
            # Build the URL of the Snyk API
            # This is an example URL, the real one may vary
            url = f"https://snyk.io/api/v1/test/python/{lib}/{version}"
            
            # Make the request to the Snyk API
            response = requests.get(url, headers=headers)
            
            # Verify if the request was successful
            if response.status_code == 200:
                data = response.json()
                
                # Process the found vulnerabilities
                vulnerabilities = []
                if "vulnerabilities" in data:
                    for vuln in data["vulnerabilities"]:
                        vuln_data = {
                            "id": vuln.get("id", "N/A"),
                            "title": vuln.get("title", "No title"),
                            "severity": {
                                "score": vuln.get("cvssScore", "N/A"),
                                "type": "CVSS"
                            },
                            "description": vuln.get("description", "No description"),
                            "references": [{"url": ref} for ref in vuln.get("references", [])],
                            "aliases": vuln.get("identifiers", {}).get("CVE", [])
                        }
                        vulnerabilities.append(vuln_data)
                
                result = {
                    "version": version,
                    "vulnerabilities": vulnerabilities
                }
                
                # Store result in cache
                snyk_cache.set(cache_key, result)
                return result
            else:
                result = {
                    "version": version,
                    "error": f"❌ Error consulting Snyk API: {response.status_code} - {response.text}"
                }
                snyk_cache.set(cache_key, result)
                return result
        
        except requests.RequestException as e:
            result = {
                "version": version,
                "error": f"❌ Error of the network consulting Snyk API: {str(e)}"
            }
            snyk_cache.set(cache_key, result)
            return result
        except Exception as e:
            result = {
                "version": version,
                "error": f"❌ Error unexpected consulting Snyk API: {str(e)}"
            }
            snyk_cache.set(cache_key, result)
            return result
    else:
        # If no API key is provided, try to consult the public Snyk database
        return snyk_public_vuln_check(lib, version)

def snyk_public_vuln_check(lib, version):
    """Consult real vulnerabilities in the public Snyk database using web scraping."""
    # Create cache key
    cache_key = f"{lib}:{version}:public"
    
    # Verify if we have a result in cache
    cached_result = snyk_cache.get(cache_key)
    if cached_result is not None:
        print(f"  🔄 Using cached result for {lib}=={version} (Snyk public)")
        return cached_result
    
    try:
        # Build the URL of the public Snyk database
        url = f"https://security.snyk.io/package/pip/{lib}/{version}"
        
        # Make the request to the Snyk page
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }
        response = requests.get(url, headers=headers)
        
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
                "source": "Snyk Public Database"
            }
            
            # Store result in cache
            snyk_cache.set(cache_key, result)
            return result
        elif response.status_code == 404:
            # No vulnerabilities found for this library/version
            result = {
                "version": version,
                "vulnerabilities": [],
                "source": "Snyk Public Database",
                "message": "✅ No vulnerabilities found for this library/version"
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
            "error": f"❌ Error consulting public Snyk database: {str(e)}"
        }
        snyk_cache.set(cache_key, result)
        return result
    except Exception as e:
        result = {
            "version": version,
            "error": f"❌ Error unexpected consulting public Snyk database: {str(e)}"
        }
        snyk_cache.set(cache_key, result)
        return result


def extract_severity(vuln_data):
    """Extrae el nivel de severidad si está disponible."""
    severities = vuln_data.get("severity", [])
    if severities:
        return ", ".join(f"{s.get('type')}: {s.get('score')}" for s in severities)
    return "UNKNOWN"


def resolve_package_version(lib, version):
    """Resolves the version of a package using the same logic as vulnerability scanning."""
    # First try with OSV
    osv_result = osv_vuln_check(lib, version)
    if "error" not in osv_result:
        return version
    
    # If OSV fails, try with NVD
    nvd_result = nvd_vuln_check(lib, version)
    if "error" not in nvd_result:
        return version
    
    # If NVD fails, try with Snyk
    snyk_result = snyk_vuln_check(lib, version)
    if "error" not in snyk_result:
        return version
    
    # If all databases fail, try to get the latest version
    print(f"⚠️  Version could not be found {version} for {lib} in the vulnerability databases")
    print(f"🔍 Trying to get the latest version of {lib} from PyPI...")
    
    try:
        # Try to get the latest version
        result = subprocess.run(
            ["pip", "index", "versions", lib],
            capture_output=True,
            text=True,
            timeout=30
        )
        
        if result.returncode == 0:
            # Extraer la versión más reciente de la salida
            output = result.stdout
            # Buscar líneas que contengan versiones
            version_lines = [line for line in output.split('\n') if 'Available versions:' in line]
            if version_lines:
                # Extract the first version from the list (the latest)
                versions_str = version_lines[0].split('Available versions:')[1].strip()
                versions = [v.strip() for v in versions_str.split(',')]
                if versions:
                    latest_version = versions[0]
                    print(f"✅ Found the latest version: {latest_version}")
                    return latest_version
        
        # Fallback: use pip show to get the installed version if it exists
        result = subprocess.run(
            ["pip", "show", lib],
            capture_output=True,
            text=True,
            timeout=30
        )
        
        if result.returncode == 0:
            # Extract the version from the output
            for line in result.stdout.split('\n'):
                if line.startswith('Version:'):
                    installed_version = line.split('Version:')[1].strip()
                    print(f"✅ Found the installed version: {installed_version}")
                    return installed_version
                    
    except Exception as e:
        print(f"⚠️  Error al intentar obtener la versión más reciente: {str(e)}")
    
    # If all fails, return the original version
    print(f"❌ Could not resolve the version for {lib}=={version}")
    return version

def get_dependency_tree(lib_with_version):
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
            # Validar que lib y version sean seguros
            if not lib or not resolved_version:
                raise ValueError("Invalid library name or version")
            
            # Intentar descargar el paquete con la versión resuelta
            result = subprocess.run(
                ["pip", "download", f"{lib}=={resolved_version}", "--no-deps", "-d", tmpdir],
                capture_output=True,
                text=True
            )
            
            # Si falla la descarga, intentar obtener dependencias de la versión más reciente
            if result.returncode != 0:
                print(f"⚠️  No se pudo descargar {lib}=={resolved_version} desde PyPI")
                print(f"    Error: {result.stderr.strip()}")
                print(f"🔍 Intentando obtener dependencias de la versión más reciente de {lib}...")
                
                # Intentar descargar la versión más reciente
                latest_result = subprocess.run(
                    ["pip", "download", lib, "--no-deps", "-d", tmpdir],
                    capture_output=True,
                    text=True
                )
                
                if latest_result.returncode != 0:
                    print(f"❌ No se pudo descargar ninguna versión de {lib}")
                    print(f"    Error: {latest_result.stderr.strip()}")
                    return []
                else:
                    print(f"⚠️  Showing dependencies of the latest version of {lib} (dependencies may be different from the requested version {resolved_version})")
                    # Add a separator line for clarity
                    print("")
            else:
                # Add a separator line for consistency
                print("")
            
            # Buscar el archivo descargado
            files = os.listdir(tmpdir)
            if not files:
                print("❌ Could not download the package.")
                return []

            pkg_path = os.path.join(tmpdir, files[0])
            # Determinar el tipo de paquete y usar la clase apropiada de pkginfo
            try:
                if pkg_path.endswith(".whl"):
                    meta = pkginfo.Wheel(pkg_path)
                elif pkg_path.endswith(".tar.gz") or pkg_path.endswith(".tar.bz2") or pkg_path.endswith(".zip") or pkg_path.endswith(".tar.xz"):
                    meta = pkginfo.SDist(pkg_path)
                elif pkg_path.endswith(".egg"):
                    meta = pkginfo.BDist(pkg_path)
                elif pkg_path.endswith(".rpm"):
                    # Soporte para paquetes RPM (si pkginfo lo soporta)
                    try:
                        meta = pkginfo.BDist(pkg_path)
                    except:
                        meta = pkginfo.SDist(pkg_path)
                else:
                    # Detección más robusta basada en extensión
                    if ".tar." in pkg_path or pkg_path.endswith(".zip"):
                        meta = pkginfo.SDist(pkg_path)
                    elif ".egg" in pkg_path:
                        meta = pkginfo.BDist(pkg_path)
                    elif pkg_path.endswith(".rpm"):
                        # Soporte para paquetes RPM (si pkginfo lo soporta)
                        try:
                            meta = pkginfo.BDist(pkg_path)
                        except:
                            meta = pkginfo.SDist(pkg_path)
                    else:
                        # Default to SDist
                        meta = pkginfo.SDist(pkg_path)
            except Exception as e:
                print(f"❌ Error reading the package: {str(e)}") 
                return

            requires = meta.requires_dist or []
            print(f"\n📦 Dependencies of {lib}=={resolved_version}:")
            for req in requires:
                print(f"  ➤ {req}")
            return requires
        except subprocess.CalledProcessError as e:
            print(f"❌ Error downloading the package: {e.stderr.decode()}")
            return []

def get_resolved_dependency_tree(lib_with_version):
    """Obtiene el árbol de dependencias resueltas para un paquete dado.
    
    Esta función utiliza la lógica unificada de resolución de versiones
    para garantizar consistencia con otras funciones del sistema.
    """
    if "==" not in lib_with_version:
        print("⚠️  El formato debe ser nombre==versión (ej: django==3.0)")
        return {}

    # Sanitizar entradas
    lib_with_version = sanitize_input(lib_with_version)
    try:
        lib, version = lib_with_version.split("==")
    except ValueError:
        print("⚠️  El formato debe ser nombre==versión (ej: django==3.0)")
        return {}

    # Usar la función unificada de resolución de versiones
    resolved_version = resolve_package_version(lib, version)
    
    # Si la versión resuelta es diferente a la solicitada, mostrar advertencia
    if resolved_version != version:
        print(f"⚠️  Resolviendo dependencias para {lib}=={resolved_version} (versión resuelta) en lugar de {lib}=={version} (versión solicitada)")
    
    print(f"\n🔎 Resolving dependency tree of {lib}=={resolved_version}...\n")

    with tempfile.TemporaryDirectory() as tmpdir:
        venv_path = os.path.join(tmpdir, "venv")
        report_path = os.path.join(tmpdir, "resolved.json")

        subprocess.run([sys.executable, "-m", "venv", venv_path], check=True)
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
                capture_output=True
            )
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

def scan_vulns_from_resolved_tree(lib_with_version):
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

        subprocess.run([sys.executable, "-m", "venv", venv_path], check=True)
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
                capture_output=True
            )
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

def extract_dependency_list(lib_with_version):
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
        print(f"⚠️  Buscando dependencias para {lib}=={resolved_version} (versión resuelta) en lugar de {lib}=={version} (versión solicitada)")
    
    print(f"🔍 Buscando dependencias para {lib}=={resolved_version}...")

    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            # Validate that lib and version are safe
            if not lib or not resolved_version:
                raise ValueError("Invalid library name or version")
            # Use the same method as get_dependency_tree
            result = subprocess.run(
                ["pip", "download", f"{lib}=={resolved_version}", "--no-deps", "-d", tmpdir],
                capture_output=True,
                text=True
            )
            
            if result.returncode != 0:
                print(f"⚠️  Could not download the package {lib}=={resolved_version}")
                print(f"    Error: {result.stderr.strip()}")
                return []
                
            # Search for the downloaded file
            files = os.listdir(tmpdir)
            if not files:
                print("❌ Could not find the downloaded package.")
                return []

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
                print(f"⚠️  Could not extract metadata from package: {str(e)}")
                return []
            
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

        except Exception as e:
            print(f"❌ Error unexpected while processing {lib}=={resolved_version}: {str(e)}")
            return []

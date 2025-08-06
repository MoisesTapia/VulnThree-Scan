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
        print("⚠️  Módulo cpe_mapper no encontrado. Usando búsqueda por palabra clave como fallback.")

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
            print(f"⚠️  Error guardando caché {self.name}: {e}")
    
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
                print(f"⚠️  Error limpiando caché {self.name}: {e}")
    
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
    
    # Eliminar caracteres peligrosos
    dangerous_chars = [';', '&', '|', '`', '$', '(', ')', '{', '}', '[', ']', '<', '>', '\\', '*', '?', '"', "'", '!', '~', '#', '%', '^', '=']
    for char in dangerous_chars:
        input_str = input_str.replace(char, '')
    
    # Limitar la longitud
    input_str = input_str[:100]
    
    # Validar que solo contenga caracteres seguros para nombres de paquetes
    import re
    if not re.match(r'^[a-zA-Z0-9_.-]+$', input_str):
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
            print(f"⚠️  No se especificó una versión para '{entry}'. Usa el formato nombre==version (ej: flask==2.2.5)")
            continue

        parts = entry.split("==")
        if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
            print(f"⚠️  Entrada inválida '{entry}'. Asegúrate de usar el formato nombre==version (ej: flask==2.2.5)")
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
        print(f"ℹ️  Añadiendo extensión '.txt' al archivo: {file_path}")
        file_path += ".txt"

    # Verificar que el archivo existe
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"❌ El archivo '{file_path}' no existe.")
    
    # Verificar que el archivo no es demasiado grande (protección contra DoS)
    file_size = os.path.getsize(file_path)
    if file_size > 10 * 1024 * 1024:  # 10 MB límite
        raise ValueError(f"❌ El archivo '{file_path}' es demasiado grande ({file_size} bytes). Límite: 10MB.")
    
    # Verificar permisos de lectura
    if not os.access(file_path, os.R_OK):
        raise PermissionError(f"❌ No se tienen permisos de lectura para el archivo '{file_path}'.")

    results = {}
    total_valid = 0
    total_skipped = 0
    line_number = 0

    with open(file_path, "r", encoding='utf-8') as f:
        for line in f:
            line_number += 1
            line = line.strip()
            
            # Saltar líneas vacías y comentarios
            if not line or line.startswith("#"):
                continue
            
            # Protección contra líneas excesivamente largas
            if len(line) > 1000:
                print(f"⚠️  Línea {line_number} demasiado larga, saltando: {line[:50]}...")
                total_skipped += 1
                continue

            # Validación mejorada con expresión regular más estricta
            match = re.match(r"^([a-zA-Z0-9][a-zA-Z0-9_.-]*[a-zA-Z0-9]|[a-zA-Z0-9])==([0-9]+(?:\.[0-9]+)*(?:[a-zA-Z0-9.-]*))$", line)
            if match:
                lib, version = match.groups()
                
                # Validaciones adicionales
                if len(lib) > 100 or len(version) > 50:
                    print(f"⚠️  Línea {line_number}: Nombre o versión demasiado largos, saltando: {line}")
                    total_skipped += 1
                    continue
                
                # Sanitizar entradas
                lib = sanitize_input(lib)
                version = sanitize_input(version)
                
                print(f"📦 Escaneando: {lib}=={version}")
                results[lib] = osv_vuln_check(lib, version)
                total_valid += 1
            else:
                print(f"⚠️  Línea {line_number} inválida, saltando: {line}")
                total_skipped += 1

    # 🧮 Resumen
    print(f"\n📊 Escaneo completado: {total_valid} librerías válidas ✅ / {total_skipped} líneas ignoradas ⚠️\n")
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
    """Consulta vulnerabilidades reales en OSV.dev para una librería con caché."""
    # Crear clave de caché
    cache_key = f"{lib}:{version}"
    
    # Verificar si tenemos un resultado en caché
    cached_result = osv_cache.get(cache_key)
    if cached_result is not None:
        print(f"  🔄 Usando resultado en caché para {lib}=={version}")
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
        
        # Manejo específico de diferentes códigos de error HTTP
        if response.status_code == 400:
            return {
                "version": version,
                "error": "❌ Error en la solicitud: Parámetros inválidos enviados a la API de OSV"
            }
        elif response.status_code == 404:
            return {
                "version": version,
                "error": "⚠️  No se encontraron vulnerabilidades para esta librería y versión"
            }
        elif response.status_code == 429:
            return {
                "version": version,
                "error": "⏳ Límite de tasa excedido. Por favor, espera antes de realizar más solicitudes"
            }
        elif response.status_code >= 500:
            result = {
                "version": version,
                "error": "🔥 Error interno del servidor de OSV. Por favor, inténtalo más tarde"
            }
            # Almacenar resultado en caché
            osv_cache.set(cache_key, result)
            return result
        
        # Para otros códigos de error no específicos
        response.raise_for_status()
        data = response.json()

        vulns = data.get("vulns", [])
        if not vulns:
            result = {
                "version": version,
                "vulnerabilities": []
            }
            # Almacenar resultado en caché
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

        # Almacenar resultado en caché
        osv_cache.set(cache_key, result)
        return result

    except requests.RequestException as e:
        result = {
            "version": version,
            "error": f"❌ Error de red consultando OSV: {str(e)}"
        }
        osv_cache.set(cache_key, result)
        return result
    except json.JSONDecodeError as e:
        result = {
            "version": version,
            "error": f"❌ Error procesando la respuesta de OSV: Formato JSON inválido"
        }
        osv_cache.set(cache_key, result)
        return result
    except Exception as e:
        return {
            "version": version,
            "error": f"❌ Error inesperado consultando OSV: {str(e)}"
        }


def nvd_vuln_check(lib, version, api_key=None):
    """Consulta vulnerabilidades en NVD para una librería con caché."""
    # Crear clave de caché
    cache_key = f"{lib}:{version}"
    
    # Verificar si tenemos un resultado en caché
    cached_result = nvd_cache.get(cache_key)
    if cached_result is not None:
        print(f"  🔄 Usando resultado en caché para {lib}=={version}")
        return cached_result
    
    # Usar la clave API de la configuración si no se proporciona una
    if api_key is None:
        api_key = config.get_nvd_api_key()
    
    try:
        # Intentar mapear el nombre del paquete a CPE si el mapeador está disponible
        cpe_name = None
        if CPE_MAPPER_AVAILABLE:
            cpe_name = map_package_to_cpe(lib)
        
        # Si tenemos un CPE, usarlo para buscar CVEs
        if cpe_name:
            print(f"  🎯 Usando CPE {cpe_name} para buscar vulnerabilidades")
            cve_data = search_cve_by_cpe(cpe_name, api_key)
            
            if cve_data and "vulnerabilities" in cve_data:
                # Procesar las vulnerabilidades encontradas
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
                    
                    # Extraer severidad si está disponible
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
                    
                    # Extraer referencias si están disponibles
                    if "references" in cve:
                        vuln_data["references"] = [{"url": ref["url"]} for ref in cve["references"]]
                    
                    # Extraer aliases (CVE IDs) si están disponibles
                    if "cveTags" in cve:
                        vuln_data["aliases"] = [tag.get("cveId", "N/A") for tag in cve["cveTags"]]
                    
                    vulnerabilities.append(vuln_data)
                
                result = {
                    "version": version,
                    "vulnerabilities": vulnerabilities
                }
                
                # Almacenar resultado en caché
                nvd_cache.set(cache_key, result)
                return result
        
        # Fallback: Buscar vulnerabilidades usando nvdlib con búsqueda por palabra clave
        print(f"  🔍 Usando búsqueda por palabra clave para {lib} {version}")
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
            # Almacenar resultado en caché
            nvd_cache.set(cache_key, result)
            return result
        
        # Procesar las vulnerabilidades encontradas
        vulnerabilities = []
        for cve in cves:
            # Verificar si esta vulnerabilidad afecta la versión específica
            # Esto es una simplificación, en una implementación más completa
            # se debería hacer un mapeo más preciso de CPE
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
        
        # Almacenar resultado en caché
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
    """Consulta vulnerabilidades en Snyk para una librería con caché."""
    # Crear clave de caché
    cache_key = f"{lib}:{version}"
    
    # Verificar si tenemos un resultado en caché
    cached_result = snyk_cache.get(cache_key)
    if cached_result is not None:
        print(f"  🔄 Usando resultado en caché para {lib}=={version}")
        return cached_result
    
    # Usar la clave API de la configuración si no se proporciona una
    if api_token is None:
        api_token = config.get_snyk_api_key()
    
    # Si se proporciona una clave API, usar la API de Snyk
    if api_token:
        try:
            # Headers para la solicitud a la API de Snyk
            headers = {
                "Authorization": f"token {api_token}",
                "Content-Type": "application/json"
            }
            
            # Construir la URL de la API de Snyk
            # Esta es una URL de ejemplo, la real puede variar
            url = f"https://snyk.io/api/v1/test/python/{lib}/{version}"
            
            # Hacer la solicitud a la API de Snyk
            response = requests.get(url, headers=headers)
            
            # Verificar si la solicitud fue exitosa
            if response.status_code == 200:
                data = response.json()
                
                # Procesar las vulnerabilidades encontradas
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
                
                # Almacenar resultado en caché
                snyk_cache.set(cache_key, result)
                return result
            else:
                result = {
                    "version": version,
                    "error": f"❌ Error consultando Snyk API: {response.status_code} - {response.text}"
                }
                snyk_cache.set(cache_key, result)
                return result
        
        except requests.RequestException as e:
            result = {
                "version": version,
                "error": f"❌ Error de red consultando Snyk API: {str(e)}"
            }
            snyk_cache.set(cache_key, result)
            return result
        except Exception as e:
            result = {
                "version": version,
                "error": f"❌ Error inesperado consultando Snyk API: {str(e)}"
            }
            snyk_cache.set(cache_key, result)
            return result
    else:
        # Si no se proporciona una clave API, intentar consultar la base de datos pública de Snyk
        return snyk_public_vuln_check(lib, version)

def snyk_public_vuln_check(lib, version):
    """Consulta vulnerabilidades en la base de datos pública de Snyk usando web scraping."""
    # Crear clave de caché
    cache_key = f"{lib}:{version}:public"
    
    # Verificar si tenemos un resultado en caché
    cached_result = snyk_cache.get(cache_key)
    if cached_result is not None:
        print(f"  🔄 Usando resultado en caché para {lib}=={version} (Snyk público)")
        return cached_result
    
    try:
        # Construir la URL de la base de datos pública de Snyk
        url = f"https://security.snyk.io/package/pip/{lib}/{version}"
        
        # Hacer la solicitud a la página de Snyk
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }
        response = requests.get(url, headers=headers)
        
        # Verificar si la solicitud fue exitosa
        if response.status_code == 200:
            # Parsear el contenido HTML para extraer vulnerabilidades
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(response.text, 'html.parser')
            
            vulnerabilities = []
            
            # Buscar todas las tablas de vulnerabilidades (puede haber múltiples secciones)
            vuln_tables = soup.find_all('table', class_='vue--table')
            
            # También buscar otros posibles contenedores de vulnerabilidades
            additional_vulns = soup.find_all('div', class_='vue--card__content')
            
            # Procesar todas las tablas encontradas
            for vuln_table in vuln_tables:
                # Buscar todas las filas de la tabla
                vuln_rows = vuln_table.find_all('tr')
                
                # Procesar cada fila de la tabla (excepto la primera que es el encabezado)
                for i, row in enumerate(vuln_rows):
                    # Saltar la primera fila que es el encabezado
                    if i == 0:
                        continue
                    
                    # Extraer las celdas de la fila
                    cells = row.find_all('td')
                    if len(cells) >= 3:  # Asegurarse de que hay suficientes celdas
                        # Extraer información de cada vulnerabilidad
                        # Primera celda: nombre y enlace de la vulnerabilidad
                        name_cell = cells[0]
                        title_elem = name_cell.find('a', class_='vue--anchor')
                        if not title_elem:
                            title_elem = name_cell.find('a')
                        title = title_elem.text.strip() if title_elem else "No title"
                        
                        # Extraer ID de vulnerabilidad
                        vuln_id = "N/A"
                        if title_elem and 'href' in title_elem.attrs:
                            vuln_link = title_elem['href']
                            # Extraer ID del enlace
                            if '/vuln/' in vuln_link:
                                vuln_id = vuln_link.split('/vuln/')[-1]
                        
                        # Segunda celda: severidad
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
                        
                        # Tercera celda: descripción
                        desc_cell = cells[2]
                        description = desc_cell.text.strip() if desc_cell else "No description"
                        
                        # Verificar si ya existe una vulnerabilidad con el mismo ID para evitar duplicados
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
            
            # Procesar vulnerabilidades adicionales fuera de tablas
            for vuln_section in additional_vulns:
                # Buscar enlaces de vulnerabilidades
                vuln_links = vuln_section.find_all('a', href=lambda x: x and '/vuln/' in x)
                
                for vuln_link_elem in vuln_links:
                    title = vuln_link_elem.text.strip() if vuln_link_elem else "No title"
                    vuln_link = vuln_link_elem['href'] if vuln_link_elem and 'href' in vuln_link_elem.attrs else ""
                    
                    # Extraer ID de vulnerabilidad
                    vuln_id = "N/A"
                    if '/vuln/' in vuln_link:
                        vuln_id = vuln_link.split('/vuln/')[-1]
                    
                    # Verificar si ya existe una vulnerabilidad con el mismo ID para evitar duplicados
                    existing_vuln = any(vuln['id'] == vuln_id for vuln in vulnerabilities)
                    if not existing_vuln and vuln_id != "N/A":
                        # Buscar severidad y descripción asociadas
                        severity = "Unknown"
                        description = "No description"
                        
                        # Intentar encontrar la severidad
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
                            
                            # Intentar encontrar la descripción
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
            
            # Fallback: buscar por selectores alternativos si no se encontraron vulnerabilidades
            if not vulnerabilities:
                # Buscar elementos con la clase que contiene las vulnerabilidades
                vuln_elements = soup.find_all('td', class_='table__data-cell--first-row')
                
                for element in vuln_elements:
                    # Extraer información de cada vulnerabilidad
                    title_elem = element.find('a', class_='anchor')
                    if not title_elem:
                        title_elem = element.find('a')
                    title = title_elem.text.strip() if title_elem else "No title"
                    
                    # Extraer ID de vulnerabilidad
                    vuln_id = "N/A"
                    if title_elem and 'href' in title_elem.attrs:
                        vuln_link = title_elem['href']
                        # Extraer ID del enlace
                        if '/vuln/' in vuln_link:
                            vuln_id = vuln_link.split('/vuln/')[-1]
                    
                    # Extraer severidad
                    severity_elem = element.find('ul', class_='severity')
                    severity = "Unknown"
                    if severity_elem:
                        severity_item = severity_elem.find('li')
                        if severity_item:
                            severity_text_elem = severity_item.find('abbr', class_='severity__text')
                            if not severity_text_elem:
                                severity_text_elem = severity_item.find('span', class_='severity__text')
                            severity = severity_text_elem.text.strip() if severity_text_elem else "Unknown"
                    
                    # Extraer descripción
                    desc_elem = element.find('div', class_='vulns-table__description')
                    if not desc_elem:
                        desc_elem = element.find('p')
                    description = desc_elem.text.strip() if desc_elem else "No description"
                    
                    # Verificar si ya existe una vulnerabilidad con el mismo ID para evitar duplicados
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
            
            # Almacenar resultado en caché
            snyk_cache.set(cache_key, result)
            return result
        elif response.status_code == 404:
            # No se encontraron vulnerabilidades para esta librería/versión
            result = {
                "version": version,
                "vulnerabilities": [],
                "source": "Snyk Public Database",
                "message": "✅ No se encontraron vulnerabilidades en la base de datos pública de Snyk"
            }
            snyk_cache.set(cache_key, result)
            return result
        else:
            result = {
                "version": version,
                "error": f"❌ Error consultando base de datos pública de Snyk: {response.status_code}"
            }
            snyk_cache.set(cache_key, result)
            return result
    
    except requests.RequestException as e:
        result = {
            "version": version,
            "error": f"❌ Error de red consultando base de datos pública de Snyk: {str(e)}"
        }
        snyk_cache.set(cache_key, result)
        return result
    except Exception as e:
        result = {
            "version": version,
            "error": f"❌ Error inesperado consultando base de datos pública de Snyk: {str(e)}"
        }
        snyk_cache.set(cache_key, result)
        return result


def extract_severity(vuln_data):
    """Extrae el nivel de severidad si está disponible."""
    severities = vuln_data.get("severity", [])
    if severities:
        return ", ".join(f"{s.get('type')}: {s.get('score')}" for s in severities)
    return "UNKNOWN"

def get_dependency_tree(lib_with_version):
    """Descarga el paquete y extrae sus dependencias (sin instalarlo)."""
    if "==" not in lib_with_version:
        print("⚠️  El formato debe ser nombre==version (ej: django==3.0)")
        return

    # Sanitizar entradas
    lib_with_version = sanitize_input(lib_with_version)
    lib, version = lib_with_version.split("==")

    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            # Validar que lib y version sean seguros
            if not lib or not version:
                raise ValueError("Invalid library name or version")
            subprocess.run(
                ["pip", "download", f"{lib}=={version}", "--no-deps", "-d", tmpdir],
                check=True,
                capture_output=True
            )
            # Buscar el archivo descargado
            files = os.listdir(tmpdir)
            if not files:
                print("❌ No se pudo descargar el paquete.")
                return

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
                        # Por defecto, intentar como SDist
                        meta = pkginfo.SDist(pkg_path)
            except Exception as e:
                print(f"❌ Error al leer el paquete: {str(e)}")
                return

            requires = meta.requires_dist or []
            print(f"\n📦 Dependencias de {lib}=={version}:")
            for req in requires:
                print(f"  ➤ {req}")
        except subprocess.CalledProcessError as e:
            print(f"❌ Error al descargar el paquete: {e.stderr.decode()}")

def get_resolved_dependency_tree(lib_with_version):
    """Obtiene el árbol de dependencias resueltas para un paquete dado.
    
    Esta función utiliza la lógica unificada de resolución de dependencias
    definida en utils.py para evitar duplicación de código.
    """
    from .utils import get_resolved_dependencies_list
    return get_resolved_dependencies_list(lib_with_version)

def scan_vulns_from_resolved_tree(lib_with_version):
    resolved_libs = []

    try:
        lib_name, lib_version = [part.strip() for part in lib_with_version.strip().split("==")]
    except ValueError:
        print("❌ Formato inválido. Usa el formato: flask==2.0")
        return {}

    print(f"\n🔎 Resolviendo árbol de dependencias de {lib_with_version}...\n")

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
            # Sanitizar entrada
            lib_with_version = sanitize_input(lib_with_version)
            
            subprocess.run(
                [pip_path, "install", lib_with_version, "--dry-run", "--report", report_path],
                check=True,
                capture_output=True
            )
        except subprocess.CalledProcessError as e:
            print("❌ pip error:", e.stderr.decode())
            return {}

        if not os.path.exists(report_path):
            print("❌ No se encontró el archivo resolved.json.")
            return {}

        with open(report_path) as f:
            data = json.load(f)

        installs = data.get("install", [])
        for pkg in installs:
            meta = pkg.get("metadata", {})
            name = meta.get("name", "").strip()
            version = meta.get("version", "").strip()

            if not name or not version:
                continue

            # Saltar el paquete raíz
            if name.lower() == lib_name.lower() and version == lib_version:
                continue

            resolved_libs.append(f"{name}=={version}")

    # Ahora escanear vulnerabilidades con scan_specific_libs
    if resolved_libs:
        print("\n🛡️ Escaneando vulnerabilidades en dependencias resueltas...\n")
        return scan_specific_libs(resolved_libs)

    return {}
    # El archivo resolved.json se elimina automáticamente al salir del bloque with tempfile.TemporaryDirectory()

def extract_dependency_list(lib_with_version):
    """
    Devuelve la lista de dependencias declaradas (sin resolver) para una librería.
    Utiliza el mismo método confiable que get_dependency_tree.
    """
    if "==" not in lib_with_version:
        print("⚠️  El formato debe ser nombre==versión (ej: django==3.0)")
        return []

    # Sanitizar entradas
    lib_with_version = sanitize_input(lib_with_version)
    lib, version = lib_with_version.split("==")
    
    print(f"🔍 Buscando dependencias para {lib}=={version}...")

    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            # Validar que lib y version sean seguros
            if not lib or not version:
                raise ValueError("Invalid library name or version")
            # Usar el mismo método que get_dependency_tree
            result = subprocess.run(
                ["pip", "download", f"{lib}=={version}", "--no-deps", "-d", tmpdir],
                capture_output=True,
                text=True
            )
            
            if result.returncode != 0:
                print(f"⚠️  No se pudo descargar el paquete {lib}=={version}")
                print(f"    Error: {result.stderr.strip()}")
                return []
                
            # Buscar el archivo descargado
            files = os.listdir(tmpdir)
            if not files:
                print("❌ No se pudo encontrar el paquete descargado.")
                return []

            pkg_path = os.path.join(tmpdir, files[0])
            requires = []
            
            # Usar el mismo método de extracción de metadatos que get_dependency_tree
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
                        # Por defecto, intentar como SDist
                        meta = pkginfo.SDist(pkg_path)
                
                requires = meta.requires_dist or []
                
            except Exception as e:
                print(f"⚠️  No se pudieron extraer metadatos del paquete: {str(e)}")
                return []
            
            # Parsear las dependencias para extraer solo los nombres de los paquetes
            parsed_deps = []
            for req in requires:
                if not req or req.isspace():
                    continue
                # Eliminar comentarios y espacios
                req = req.split('#')[0].strip()
                # Extraer solo el nombre del paquete (antes de cualquier [,(,=,<,>,~,!,;])
                pkg_name = re.split(r'[\[\]()=<>~!;]', req)[0].strip()
                if pkg_name and pkg_name not in parsed_deps:
                    parsed_deps.append(pkg_name)
            
            print(f"✅ Se encontraron {len(parsed_deps)} dependencias para {lib}=={version}")
            if parsed_deps:
                print(f"   → Dependencias: {', '.join(parsed_deps)}")
            return parsed_deps

        except Exception as e:
            print(f"❌ Error inesperado al procesar {lib}=={version}: {str(e)}")
            return []

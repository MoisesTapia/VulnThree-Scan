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

# Importar la configuración
from .config import config

# Importar el mapeador de CPE si existe
try:
    from .cpe_mapper import map_package_to_cpe, search_cve_by_cpe
    CPE_MAPPER_AVAILABLE = True
except ImportError:
    CPE_MAPPER_AVAILABLE = False
    print("⚠️  Módulo cpe_mapper no encontrado. Usando búsqueda por palabra clave como fallback.")

OSV_API_URL = "https://api.osv.dev/v1/query"


class SimpleCache:
    """Una clase de caché simple para almacenar resultados de consultas de vulnerabilidades."""
    def __init__(self, max_size=100):
        self.cache = {}
        self.max_size = max_size
    
    def get(self, key):
        """Obtiene un valor del caché si existe."""
        return self.cache.get(key)
    
    def set(self, key, value):
        """Almacena un valor en el caché, eliminando entradas antiguas si es necesario."""
        if len(self.cache) >= self.max_size:
            # Eliminar la primera entrada (FIFO)
            first_key = next(iter(self.cache))
            del self.cache[first_key]
        self.cache[key] = value

# Instancia global de caché para OSV
osv_cache = SimpleCache()

# Instancia global de caché para NVD
nvd_cache = SimpleCache()

# Instancia global de caché para Snyk
snyk_cache = SimpleCache()

def sanitize_input(input_str):
    """Sanitiza las entradas para prevenir inyecciones de comandos."""
    if not isinstance(input_str, str):
        raise ValueError("Input must be a string")
    
    # Eliminar caracteres peligrosos
    dangerous_chars = [';', '&', '|', '`', '$', '(', ')', '{', '}', '[', ']', '<', '>', '\\']
    for char in dangerous_chars:
        input_str = input_str.replace(char, '')
    
    # Limitar la longitud
    input_str = input_str[:100]
    
    return input_str

def get_installed_libraries():
    output = subprocess.check_output(["pip", "freeze"]).decode()
    libraries = [line.strip() for line in output.splitlines() if "==" in line]
    # Sanitizar los nombres de las librerías
    return [sanitize_input(lib.split("==")[0]) for lib in libraries]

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
    
    # Si no se proporciona una clave API, no podemos consultar Snyk
    if not api_token:
        result = {
            "version": version,
            "error": "❌ No se proporcionó una clave API de Snyk. La integración con Snyk requiere una clave API."
        }
        snyk_cache.set(cache_key, result)
        return result
    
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
                "error": f"❌ Error consultando Snyk: {response.status_code} - {response.text}"
            }
            snyk_cache.set(cache_key, result)
            return result
    
    except requests.RequestException as e:
        result = {
            "version": version,
            "error": f"❌ Error de red consultando Snyk: {str(e)}"
        }
        snyk_cache.set(cache_key, result)
        return result
    except Exception as e:
        result = {
            "version": version,
            "error": f"❌ Error inesperado consultando Snyk: {str(e)}"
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
                elif pkg_path.endswith(".tar.gz") or pkg_path.endswith(".tar.bz2") or pkg_path.endswith(".zip"):
                    meta = pkginfo.SDist(pkg_path)
                elif pkg_path.endswith(".egg"):
                    meta = pkginfo.BDist(pkg_path)
                else:
                    # Intentar determinar el tipo de paquete por extensión
                    if ".tar." in pkg_path or pkg_path.endswith(".zip"):
                        meta = pkginfo.SDist(pkg_path)
                    elif ".egg" in pkg_path:
                        meta = pkginfo.BDist(pkg_path)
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
    from .utils import resolve_dependency_tree
    return resolve_dependency_tree(lib_with_version)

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
                elif pkg_path.endswith(".tar.gz") or pkg_path.endswith(".tar.bz2") or pkg_path.endswith(".zip"):
                    meta = pkginfo.SDist(pkg_path)
                elif pkg_path.endswith(".egg"):
                    meta = pkginfo.BDist(pkg_path)
                else:
                    if ".tar." in pkg_path or pkg_path.endswith(".zip"):
                        meta = pkginfo.SDist(pkg_path)
                    elif ".egg" in pkg_path:
                        meta = pkginfo.BDist(pkg_path)
                    else:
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

import os
import subprocess
import json
import re
import requests
import tempfile
import pkginfo
import sys

OSV_API_URL = "https://api.osv.dev/v1/query"

def get_installed_libraries():
    output = subprocess.check_output(["pip", "freeze"]).decode()
    libraries = [line.strip() for line in output.splitlines() if "==" in line]
    return [lib.split("==")[0] for lib in libraries]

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
    # Forzar extensión .txt si no la tiene
    if not file_path.endswith(".txt"):
        print(f"ℹ️  Añadiendo extensión '.txt' al archivo: {file_path}")
        file_path += ".txt"

    if not os.path.exists(file_path):
        raise FileNotFoundError(f"❌ El archivo '{file_path}' no existe.")

    results = {}
    total_valid = 0
    total_skipped = 0

    with open(file_path, "r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            match = re.match(r"^([a-zA-Z0-9_.\-]+)==([a-zA-Z0-9_.\-]+)$", line)
            if match:
                lib, version = match.groups()
                print(f"📦 Escaneando: {lib}=={version}")
                results[lib] = osv_vuln_check(lib, version)
                total_valid += 1
            else:
                print(f"⚠️  Saltando línea inválida: {line}")
                total_skipped += 1

    # 🧮 Resumen
    print(f"\n📊 Escaneo completado: {total_valid} librerías válidas ✅ / {total_skipped} líneas ignoradas ⚠️\n")
    return results

def get_installed_version(package_name):
    try:
        output = subprocess.check_output(["pip", "show", package_name]).decode()
        for line in output.splitlines():
            if line.startswith("Version:"):
                return line.split(":", 1)[1].strip()
    except subprocess.CalledProcessError:
        return "unknown"
    return "unknown"

def osv_vuln_check(lib, version):
    """Consulta vulnerabilidades reales en OSV.dev para una librería."""
    try:
        payload = {
            "package": {
                "name": lib,
                "ecosystem": "PyPI"
            },
            "version": version
        }
        response = requests.post(OSV_API_URL, json=payload)
        response.raise_for_status()
        data = response.json()

        vulns = data.get("vulns", [])
        if not vulns:
            return {
                "version": version,
                "vulnerabilities": []
            }

        return {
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

    except requests.RequestException as e:
        return {
            "version": version,
            "error": f"❌ Error consultando OSV: {str(e)}"
        }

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
            if pkg_path.endswith(".whl"):
                meta = pkginfo.Wheel(pkg_path)
            elif pkg_path.endswith(".tar.gz"):
                meta = pkginfo.SDist(pkg_path)
            else:
                print("❌ Formato de paquete no compatible.")
                return

            requires = meta.requires_dist or []
            print(f"\n📦 Dependencias de {lib}=={version}:")
            for req in requires:
                print(f"  ➤ {req}")
        except subprocess.CalledProcessError as e:
            print(f"❌ Error al descargar el paquete: {e.stderr.decode()}")

def get_resolved_dependency_tree(lib_with_version):
    print(f"\n🔎 Resolviendo árbol de dependencias de {lib_with_version}...\n")

    try:
        lib_name, lib_version = [part.strip() for part in lib_with_version.strip().split("==")]
    except ValueError:
        print("❌ Formato inválido. Usa el formato: paquete==versión (ej: flask==2.0)")
        return []

    resolved = []

    with tempfile.TemporaryDirectory() as tmpdir:
        venv_path = os.path.join(tmpdir, "venv")
        report_path = os.path.join(tmpdir, "resolved.json")

        # Crear entorno virtual limpio
        subprocess.run([sys.executable, "-m", "venv", venv_path], check=True)
        pip_path = os.path.join(venv_path, "bin", "pip")

        # Ejecutar pip install --dry-run con reporte
        try:
            subprocess.run(
                [pip_path, "install", lib_with_version, "--dry-run", "--report", report_path],
                check=True,
                capture_output=True
            )
        except subprocess.CalledProcessError as e:
            print("❌ pip error:", e.stderr.decode())
            return []

        if not os.path.exists(report_path):
            print("❌ No se generó el archivo resolved.json.")
            return []

        with open(report_path) as f:
            data = json.load(f)

        installs = data.get("install", [])
        if not installs:
            print("⚠️  No se encontraron dependencias.")
            return []

        for pkg in installs:
            metadata = pkg.get("metadata", {})
            name = metadata.get("name", "").strip()
            version = metadata.get("version", "").strip()

            if not name or not version:
                continue

            # Omitir el paquete raíz
            if name.lower() == lib_name.lower() and version == lib_version:
                continue

            print(f"  ➤ {name}=={version}")
            resolved.append(f"{name}=={version}")

        os.remove(report_path)
        return resolved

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
        pip_path = os.path.join(venv_path, "bin", "pip")

        try:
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

        os.remove(report_path)

    # Ahora escanear vulnerabilidades con scan_specific_libs
    if resolved_libs:
        print("\n🛡️ Escaneando vulnerabilidades en dependencias resueltas...\n")
        return scan_specific_libs(resolved_libs)

    return {}

def extract_dependency_list(lib_with_version):
    """Devuelve la lista de dependencias declaradas (sin resolver) para una librería."""
    if "==" not in lib_with_version:
        print("⚠️  El formato debe ser nombre==versión (ej: flask==2.0)")
        return []

    lib, version = lib_with_version.split("==")

    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            subprocess.run(
                ["pip", "download", f"{lib}=={version}", "--no-deps", "-d", tmpdir],
                check=True,
                capture_output=True
            )
            files = os.listdir(tmpdir)
            if not files:
                print("❌ No se pudo descargar el paquete.")
                return []

            pkg_path = os.path.join(tmpdir, files[0])
            meta = None
            if pkg_path.endswith(".whl"):
                meta = pkginfo.Wheel(pkg_path)
            elif pkg_path.endswith(".tar.gz"):
                meta = pkginfo.SDist(pkg_path)
            else:
                print("❌ Formato de paquete no compatible.")
                return []

            requires = meta.requires_dist or []
            return [req for req in requires]

        except subprocess.CalledProcessError as e:
            print(f"❌ Error al descargar el paquete: {e.stderr.decode()}")
            return []

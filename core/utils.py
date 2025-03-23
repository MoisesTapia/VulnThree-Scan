from tabulate import tabulate
import tempfile
import subprocess
import sys
import os
import json


def mostrar_tabla_resultados(results):
    """Muestra resultados en tabla solo con ID, Severidad y CVE."""
    for lib, data in results.items():
        print(f"\n📘 Librería: {lib}=={data['version']}")
        vulns = data.get("vulnerabilities", [])

        if not vulns:
            print("✅ Sin vulnerabilidades reportadas en OSV\n")
            continue

        tabla = []
        for vuln in vulns:
            # Extraer solo los aliases que contienen "CVE-"
            cves = [a for a in vuln.get("aliases", []) if "CVE-" in a]
            cve_str = ", ".join(cves) if cves else "N/A"

            tabla.append([
                vuln.get("id", "N/A"),
                vuln.get("severity", "UNKNOWN"),
                cve_str
            ])

        headers = ["ID", "Severidad", "CVE"]
        print(tabulate(tabla, headers=headers, tablefmt="fancy_grid"))

def get_resolved_dependencies_list(lib_with_version: str):
    """Devuelve una lista de dependencias resueltas en formato [ 'lib==version', ... ]"""
    try:
        lib_name, lib_version = [part.strip() for part in lib_with_version.strip().split("==")]
    except ValueError:
        print("❌ Formato inválido. Usa el formato: paquete==versión (ej: flask==2.0)")
        return []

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

        resolved = []
        for pkg in installs:
            metadata = pkg.get("metadata", {})
            name = metadata.get("name", "").strip()
            version = metadata.get("version", "").strip()

            if not name or not version:
                continue

            # Omitir el paquete raíz
            if name.lower() == lib_name.lower() and version == lib_version:
                continue

            resolved.append(f"{name}=={version}")

        return resolved
from tabulate import tabulate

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

# multi_db_formatter.py

# Esta función se mantiene para compatibilidad pero ya no se usa en la CLI
# Se ha reemplazado por mostrar_resultados_detallados que usa la tabla existente
def _mostrar_resultados_detallados_legacy(results):
    """Muestra los resultados detallados del escaneo con múltiples bases de datos."""
    print("\n=== Resultados detallados del escaneo ===")
    
    for lib, data in results.items():
        version = data.get("version", "unknown")
        print(f"\n🛡️  {lib}=={version}")
        
        sources = data.get("sources", {})
        for source, source_data in sources.items():
            print(f"\n  {source.upper()} ({len(source_data.get('vulnerabilities', []))} vulnerabilidades):")
            
            if "error" in source_data:
                print(f"    ❌ Error: {source_data['error']}")
                continue
                
            for vuln in source_data.get("vulnerabilities", []):
                print(f"    - ID: {vuln.get('id', 'N/A')}")
                summary = vuln.get('summary', 'No description available')
                if summary:
                    print(f"      Resumen: {summary[:100]}...")
                else:
                    print(f"      Resumen: No description available")
                
                if "severity" in vuln:
                    if isinstance(vuln["severity"], dict):
                        print(f"      Severidad: {vuln['severity'].get('type', 'N/A')} - {vuln['severity'].get('score', 'N/A')}")
                    else:
                        print(f"      Severidad: {vuln['severity']}")
                print()

def mostrar_resumen_breve(results):
    """Muestra un resumen breve del escaneo con múltiples bases de datos."""
    print("\n=== Resumen del escaneo ===")
    
    for lib, data in results.items():
        version = data.get("version", "unknown")
        sources = data.get("sources", {})
        
        # Contar vulnerabilidades por fuente
        vuln_counts = {}
        for source, source_data in sources.items():
            if "error" not in source_data:
                vuln_counts[source] = len(source_data.get('vulnerabilities', []))
            else:
                vuln_counts[source] = "Error"
        
        print(f"\n🛡️  {lib}=={version}:")
        for source, count in vuln_counts.items():
            print(f"  {source.upper()}: {count} vulnerabilidades")

def mostrar_resultados_detallados(results):
    """Muestra los resultados detallados del escaneo con múltiples bases de datos en formato de tabla."""
    from .utils import mostrar_tabla_resultados
    
    # Crear un diccionario compatible con la función existente
    formatted_results = {}
    
    for lib, data in results.items():
        version = data.get("version", "unknown")
        sources = data.get("sources", {})
        
        # Combinar vulnerabilidades de todas las fuentes
        all_vulns = []
        for source, source_data in sources.items():
            if "error" not in source_data:
                vulns = source_data.get('vulnerabilities', [])
                # Añadir información de la fuente a cada vulnerabilidad
                for vuln in vulns:
                    vuln_copy = vuln.copy()
                    vuln_copy['source'] = source.upper()
                    all_vulns.append(vuln_copy)
        
        formatted_results[f"{lib}=={version}"] = {
            "version": version,
            "vulnerabilities": all_vulns
        }
    
    # Mostrar resultados usando la función existente
    mostrar_tabla_resultados(formatted_results)

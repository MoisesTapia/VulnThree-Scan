# multi_db_formatter.py

# This function is maintained for compatibility but is no longer used in the CLI
# It has been replaced by mostrar_resultados_detallados which uses the existing table
def _mostrar_resultados_detallados_legacy(results):
    """Displays detailed results of the scan with multiple databases."""
    print("\n=== Detailed scan results ===")
    
    for lib, data in results.items():
        version = data.get("version", "unknown")
        print(f"\n🛡️  {lib}=={version}")
        
        sources = data.get("sources", {})
        for source, source_data in sources.items():
            print(f"\n  {source.upper()} ({len(source_data.get('vulnerabilities', []))} vulnerabilities):")
            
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
    """Displays a brief summary of the scan with multiple databases."""
    print("\n=== Scan Summary ===")
    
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
            print(f"  {source.upper()}: {count} vulnerabilities")

def mostrar_resultados_detallados(results):
    """Displays detailed results of the scan with multiple databases in table format."""
    from .scan_contract import flatten_results
    from .utils import mostrar_tabla_resultados

    mostrar_tabla_resultados(flatten_results(results))

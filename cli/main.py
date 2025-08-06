import sys
import os
import argparse
from core import scanner, formatter, analyzer, diagram
from core.utils import get_resolved_dependencies_list
from core.vulnerability_scanner import scan_multiple_libraries
from core.multi_db_formatter import mostrar_resumen_breve, mostrar_resultados_detallados
from dotenv import load_dotenv

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


def main():
    load_dotenv()

    parser = argparse.ArgumentParser(
        description="🔍 vulnthree - Python library vulnerability scanning tool"
    )

    # Opciones de escaneo
    parser.add_argument("-sl", "--scan-lib", nargs='+', help="Scan one or more specific libraries using multiple vulnerability databases (OSV, NVD, Snyk).")
    parser.add_argument("-sr", "--scan-req", help="Scan a requirements.txt file using multiple vulnerability databases (OSV, NVD, Snyk).")

    # arbol de dependencias
    parser.add_argument("-dt", "--dependency-tree", nargs='+',
                        help="Displays declared dependencies of multiple libraries (formato: nombre==versión)")

    parser.add_argument("-rt", "--resolved-tree", nargs='+',
                        help="Resolves and prints final dependencies of multiple libraries")

    parser.add_argument(
        "--scan-resolved",
        help="Resolves dependencies and identifies vulnerabilities in each package (formato: flask==2.0)"
    )

    parser.add_argument(
        "--scan-after-resolve",
        action="store_true",
        help="After --resolved-tree, scan all resolved dependencies for vulnerabilities"
    )

    # Generate Graph
    parser.add_argument("-d", "--diagram-three", action="store_true",
                        help="Generate a diagram with library and dependencies.")
    parser.add_argument("-dv", "--diagram-vuln-three", action="store_true",
                        help="Generate a diagram with library, dependencies and its vulnerabilities.")


    # Opciones de salida
    parser.add_argument("-o", "--output", action="store_true", help="Enables report generation.")
    parser.add_argument("-cdx", "--cyclonedx", action="store_true", help="Generates report in CycloneDX format.")
    parser.add_argument("-spdx", "--spdx", action="store_true", help="Generates report in SPDX format.")
    parser.add_argument("-swid", "--swid", action="store_true", help="Generates report in SWID format.")
    parser.add_argument("-oa", "--output-all", action="store_true", help="Generates all output formats.")

    # Análisis con ChatGPT
    parser.add_argument("-gpt", "--check-gpt", action="store_true", help="Analyze the results with ChatGPT.")
    parser.add_argument("-token", "--gpt-token", help="OpenAI API Token (optional if you are using .env).")
    
    # Análisis de licencias
    parser.add_argument("--check-licenses", action="store_true", help="Analyze software licenses of dependencies for compliance.")
    parser.add_argument("--check-licenses-file", help="Analyze software licenses from a requirements file.")
    parser.add_argument("--check-licenses-pk", nargs='+', help="Analyze software licenses by fetching directly from PyPI (format: package==version or package).")

    args = parser.parse_args()

    results = {}

    # Análisis de licencias
    if args.check_licenses:
        # Importar el módulo de análisis de licencias
        try:
            from core.license_analyzer import analyze_single_package, format_license_results
            
            if args.scan_lib:
                # Analizar licencias de las librerías especificadas
                license_results = []
                for lib in args.scan_lib:
                    # Extraer solo el nombre de la librería sin la versión
                    lib_name = lib.split('==')[0] if '==' in lib else lib
                    result = analyze_single_package(lib_name)
                    license_results.append(result)
                
                # Mostrar resultados
                print(format_license_results(license_results))
            else:
                print("⚠️  Por favor especifique librerías para analizar con -sl/--scan-lib")
            return
        except ImportError as e:
            print(f"❌ Error al importar el módulo de análisis de licencias: {e}")
            return
    
    if args.check_licenses_file:
        # Importar el módulo de análisis de licencias
        try:
            from core.license_analyzer import analyze_requirements_file, format_license_results
            
            # Analizar licencias desde el archivo requirements
            license_results = analyze_requirements_file(args.check_licenses_file)
            
            # Mostrar resultados
            print(format_license_results(license_results))
            return
        except ImportError as e:
            print(f"❌ Error al importar el módulo de análisis de licencias: {e}")
            return
    
    # Análisis de licencias directamente desde PyPI
    if args.check_licenses_pk:
        # Importar el módulo de análisis de licencias
        try:
            from core.license_analyzer import analyze_single_package, format_license_results
            
            # Analizar licencias de las librerías especificadas desde PyPI
            license_results = []
            for lib in args.check_licenses_pk:
                # Extraer nombre y versión de la librería
                if '==' in lib:
                    lib_name, version = lib.split('==', 1)
                    # Para análisis desde PyPI, pasamos el nombre del paquete y la versión por separado
                    result = analyze_single_package(lib_name, force_pypi=True, version=version)
                else:
                    lib_name = lib
                    result = analyze_single_package(lib_name, force_pypi=True)
                
                license_results.append(result)
            
            # Mostrar resultados
            print(format_license_results(license_results))
            return
        except ImportError as e:
            print(f"❌ Error al importar el módulo de análisis de licencias: {e}")
            return
    
    # Árbol de dependencias (declaradas)
    if args.dependency_tree:
        for lib in args.dependency_tree:
            # Si también se pasó --diagram-three, generar el diagrama visual
            if args.diagram_three:
                deps = scanner.extract_dependency_list(lib)
                utils.generate_dependency_diagram(lib, deps)
            else:
                scanner.get_dependency_tree(lib)
        return

    # Diagrama visual del árbol de dependencias declaradas
    if args.diagram_three and args.dependency_tree:
        for lib in args.dependency_tree:
            print(f"🧬 Generando diagrama para {lib}...")
            utils.generate_dependency_diagram(lib)
        return

    if args.resolved_tree:
        all_deps = []

        for lib in args.resolved_tree:
            print(f"\n🔎 Resolving dependency tree {lib}...\n")
            resolved = get_resolved_dependencies_list(lib)

            if not resolved:
                print(f"⚠️  No dependencies were found for {lib}.")
                # Continuar con la siguiente librería en lugar de detenerse
                continue

            # Verificar si resolved es un diccionario o una lista
            if isinstance(resolved, dict):
                # Convertir el diccionario de dependencias en una lista
                resolved_list = []
                for dep_name, dep_info in resolved.items():
                    if dep_name != lib:  # Omitir el paquete raíz
                        resolved_list.append(f"{dep_name}=={dep_info['version']}")
            else:
                # Si ya es una lista, usarla directamente
                resolved_list = resolved

            for dep in resolved_list:
                print(f"  ➤ {dep}")

            # Agregar la librería principal y sus dependencias a la lista
            # Solo si no están ya en la lista para evitar duplicados
            if lib not in all_deps:
                all_deps.append(lib)
            for dep in resolved_list:
                if dep not in all_deps:
                    all_deps.append(dep)

        # Ordenar alfabéticamente
        all_deps = sorted(all_deps)

        if args.scan_after_resolve:
            print("\n🔍 Escaneando vulnerabilidades de todas las dependencias resueltas...\n")
            results = scanner.scan_specific_libs(all_deps)

            if not any([args.output, args.output_all, args.cyclonedx, args.spdx, args.swid, args.check_gpt]):
                utils.mostrar_tabla_resultados(results)

            if args.output or args.output_all:
                if args.output_all or args.cyclonedx:
                    formatter.to_cyclonedx(results)
                if args.output_all or args.spdx:
                    formatter.to_spdx(results)
                if args.output_all or args.swid:
                    formatter.to_swid(results)
                if args.output_all or args.output:
                    formatter.to_json(results)

            if args.diagram_vuln_three:
                print("🕸️ Generando diagrama de vulnerabilidades interactivo en HTML...")
                utils.generate_html_from_diagram_data(results)

            if args.check_gpt:
                token = args.gpt_token or os.getenv("OPENAI_API_KEY")
                if not token:
                    print("❌ Token de OpenAI no proporcionado.")
                    return

                if results:
                    analyzer.analyze_with_gpt(results, token)
                else:
                    last_arg = sys.argv[-1]
                    if last_arg.endswith(".json") and os.path.exists(last_arg):
                        analyzer.analyze_report_with_gpt(last_arg, token)
                    else:
                        print("⚠️ No hay resultados para analizar ni reporte válido proporcionado.")
            return
        else:
            # Si no se solicitó escanear después de resolver, simplemente terminar
            return

    if args.scan_resolved:
        results = scanner.scan_vulns_from_resolved_tree(args.scan_resolved)
        if results:
            utils.mostrar_tabla_resultados(results)
        return

    # Escaneo de librerías específicas con múltiples bases de datos (comportamiento predeterminado)
    if args.scan_lib:
        print(f"📦 Scanning libraries with multiple databases: {args.scan_lib}")
        results = scan_multiple_libraries(args.scan_lib)
        
        # Generar diagrama si se solicitó
        if args.diagram_three:
            for lib in args.scan_lib:
                print(f"🧬 Generando diagrama para {lib}...")
                # Extraer solo el nombre de la librería sin la versión
                lib_name = lib.split('==')[0] if '==' in lib else lib
                deps = scanner.extract_dependency_list(lib)
                utils.generate_dependency_diagram(lib, deps)  # Pasar lib completo para mantener la versión en el nombre
            return
        
        # Generar diagrama de vulnerabilidades si se solicitó
        if args.diagram_vuln_three:
            print("🕸️ Generando diagrama de vulnerabilidades interactivo en HTML...")
            utils.generate_html_from_diagram_data(results)
            return
        
        # Mostrar resultados detallados en tabla
        mostrar_resultados_detallados(results)
        return

    # Escaneo de librerías específicas
    if args.scan_lib:
        print(f"📦 Scanning libraries: {args.scan_lib}")
        results = scanner.scan_specific_libs(args.scan_lib)
        
        # Generar diagrama si se solicitó
        if args.diagram_three:
            for lib in args.scan_lib:
                print(f"🧬 Generando diagrama para {lib}...")
                # Extraer solo el nombre de la librería sin la versión
                lib_name = lib.split('==')[0] if '==' in lib else lib
                deps = scanner.extract_dependency_list(lib)
                utils.generate_dependency_diagram(lib_name, deps)
            return
        
        # Generar diagrama de vulnerabilidades si se solicitó
        if args.diagram_vuln_three:
            print("🕸️ Generando diagrama de vulnerabilidades interactivo en HTML...")
            utils.generate_html_from_diagram_data(results)
            return

    # Escaneo de archivo requirements.txt
    elif args.scan_req:
        print(f"📄 Scanning File: {args.scan_req}")
        results = scanner.scan_from_requirements(args.scan_req)
        
        # Generar diagrama de vulnerabilidades si se solicitó
        if args.diagram_vuln_three:
            print("🕸️ Generando diagrama de vulnerabilidades interactivo en HTML...")
            utils.generate_html_from_diagram_data(results)
            return

    else:
        parser.print_help()
        return

    # Mostrar tabla si no se pidió salida ni análisis GPT
    if not any([args.output, args.output_all, args.cyclonedx, args.spdx, args.swid, args.check_gpt]):
        # print("hello")
        utils.mostrar_tabla_resultados(results)

    # Generación de reportes
    if args.output or args.output_all:
        if args.output_all or args.cyclonedx:
            formatter.to_cyclonedx(results)
        if args.output_all or args.spdx:
            formatter.to_spdx(results)
        if args.output_all or args.swid:
            formatter.to_swid(results)
        if args.output_all or args.output:
            formatter.to_json(results)

    # Análisis con GPT
    if args.check_gpt:
        token = args.gpt_token or os.getenv("OPENAI_API_KEY")
        if not token:
            print("❌ Token de OpenAI no proporcionado.")
            return
        analyzer.analyze_with_gpt(results, token)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n🛑 Execution interrupted by user (Ctrl+C). Exiting gracefully...")
        sys.exit(0)

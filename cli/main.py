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
                        help="Displays declared dependencies of multiple libraries (format: name==version)")

    parser.add_argument("-rt", "--resolved-tree", nargs='+',
                        help="Resolves and prints final dependencies of multiple libraries")

    parser.add_argument("--scan", action="store_true",
                        help="Scan vulnerabilities in resolved dependencies (to be used with --resolved-tree)")

    # Generate Graph
    parser.add_argument("-d", "--diagram-three", action="store_true",
                        help="Generate a diagram with library and dependencies.")
    parser.add_argument("-dv", "--diagram-vuln-three", action="store_true",
                        help="Generate a diagram with library, dependencies and its vulnerabilities.")


    # Output options
    parser.add_argument("-o", "--output", action="store_true", help="Enables report generation.")
    parser.add_argument("-cdx", "--cyclonedx", action="store_true", help="Generates report in CycloneDX format.")
    parser.add_argument("-spdx", "--spdx", action="store_true", help="Generates report in SPDX format.")
    parser.add_argument("-swid", "--swid", action="store_true", help="Generates report in SWID format.")
    parser.add_argument("-oa", "--output-all", action="store_true", help="Generates all output formats.")

    # ChatGPT Analysis
    parser.add_argument("-gpt", "--check-gpt", action="store_true", help="Analyze the results with ChatGPT.")
    parser.add_argument("-token", "--gpt-token", help="OpenAI API Token (optional if you are using .env).")
    
    # License Analysis
    parser.add_argument("--check-licenses", nargs='*', help="Analyze software licenses of dependencies for compliance. Can specify packages directly (format: package==version or package).")
    parser.add_argument("--check-licenses-file", help="Analyze software licenses from a requirements file.")
    parser.add_argument("--check-licenses-pk", nargs='+', help="Analyze software licenses by fetching directly from PyPI (format: package==version or package).")

    args = parser.parse_args()

    results = {}

    # Análisis de licencias
    if args.check_licenses is not None:
        # Importar el módulo de análisis de licencias
        try:
            from core.license_analyzer import analyze_single_package, format_license_results
            
            # Determinar qué paquetes analizar
            packages_to_analyze = []
            
            # Si se especificaron paquetes directamente con --check-licenses
            if args.check_licenses:
                packages_to_analyze.extend(args.check_licenses)
            
            # Si también se especificaron paquetes con -sl/--scan-lib
            if args.scan_lib:
                packages_to_analyze.extend(args.scan_lib)
            
            if packages_to_analyze:
                # Analizar licencias de las librerías especificadas
                license_results = []
                for lib in packages_to_analyze:
                    # Extraer nombre y versión de la librería
                    if '==' in lib:
                        lib_name, lib_version = lib.split('==', 1)
                        result = analyze_single_package(lib_name, version=lib_version)
                    else:
                        lib_name = lib
                        result = analyze_single_package(lib_name)
                    license_results.append(result)
                
                # Mostrar resultados de licencias
                print("\n\U0001F4C4 License Analysis Results:")
                print("=" * 50)
                print(format_license_results(license_results))
                
                # If also scan-lib was requested, continue with scanning
            if not args.scan_lib:
                # Only license analysis was requested, exit here
                return
        except ImportError as e:
            print(f"❌ Error importing license analyzer module: {e}")
            return
    
    if args.check_licenses_file:
        # Import the license analyzer module
        try:
            from core.license_analyzer import analyze_requirements_file, format_license_results
            
            # Analizar licencias desde el archivo requirements
            license_results = analyze_requirements_file(args.check_licenses_file)
            
            # Show results
            print(format_license_results(license_results))
            return
        except ImportError as e:
            print(f"❌ Error importing license analyzer module: {e}")
            return
    
    # Analyze licenses directly from PyPI
    if args.check_licenses_pk:
        # Import the license analyzer module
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
            
            # Show results
            print(format_license_results(license_results))
            return
        except ImportError as e:
            print(f"❌ Error importing license analyzer module: {e}")
            return
    
    # Dependency tree (declared)
    if args.dependency_tree:
        for lib in args.dependency_tree:
            # If also diagram-three was requested, generate the visual diagram
            if args.diagram_three:
                deps = scanner.extract_dependency_list(lib)
                utils.generate_dependency_diagram(lib, deps)
            else:
                deps = scanner.get_dependency_tree(lib)
                if deps:
                    print(f"\n📦 Dependencies found for {lib}:")
                    for dep in deps:
                        print(f"  ➤ {dep}")
                else:
                    print(f"\n⚠️  No dependencies found for {lib}.")
        return

    # Diagram    of the declared dependency tree
    if args.diagram_three and args.dependency_tree:
        for lib in args.dependency_tree:
            print(f"🧬 Generating diagram for {lib}...")
            utils.generate_dependency_diagram(lib)
        return

    if args.resolved_tree:
        all_deps = []

        for lib in args.resolved_tree:
            print(f"\n🔎 Resolving dependency tree {lib}...\n")
            resolved = get_resolved_dependencies_list(lib)

            if not resolved:
                print(f"⚠️  No dependencies were found for {lib}.")
                # Continue with the next library instead of stopping
                continue

            # Verify if resolved is a dictionary or a list
            if isinstance(resolved, dict):
                # Convert the dictionary of dependencies into a list
                resolved_list = []
                for dep_name, dep_info in resolved.items():
                    if dep_name != lib:  # Omitir el paquete raíz
                        resolved_list.append(f"{dep_name}=={dep_info['version']}")
            else:
                # If it's already a list, use it directly
                resolved_list = resolved

            # Show resolved dependencies
            if resolved_list:
                print(f"\n✅ Resolved dependencies found for {lib}:")
                for dep in resolved_list:
                    print(f"  ➤ {dep}")
            else:
                print(f"\n⚠️  No resolved dependencies found for {lib}.")

            # Add the main library and its dependencies to the list
            # Only if they are not already in the list to avoid duplicates
            if lib not in all_deps:
                all_deps.append(lib)
            for dep in resolved_list:
                if dep not in all_deps:
                    all_deps.append(dep)

        # Sort alphabetically
        all_deps = sorted(all_deps)

        # If vulnerability scanning was requested, do it now
        if args.scan:
            print("\n🔍 Scanning vulnerabilities for all resolved dependencies...\n")
            results = scanner.scan_specific_libs(all_deps)

            if not any([args.output, args.output_all, args.cyclonedx, args.spdx, args.swid, args.check_gpt]):
                mostrar_resultados_detallados(results)

            if args.output or args.output_all:
                if args.output_all or args.cyclonedx:
                    formatter.to_cyclonedx(results)
                if args.output_all or args.spdx:
                    formatter.to_spdx(results)
                if args.output_all or args.swid:
                    formatter.to_swid(results)

            if args.check_gpt:
                token = os.getenv("OPENAI_API_KEY")
                if not token:
                    print("⚠️ No OpenAI API key found. Set the OPENAI_API_KEY environment variable.")
                    return

                # Generate temporary report
                temp_report = "temp_report.json"
                formatter.to_json(results, temp_report)
                analyzer.analyze_report_with_gpt(temp_report, token)
                # Delete temporary report
                if os.path.exists(temp_report):
                    os.remove(temp_report)
            return
        else:
            # If no scanning was requested, simply terminate
            return

    # Scan specific libraries with multiple databases (default behavior)
    if args.scan_lib:
        print(f"📦 Scanning libraries with multiple databases: {args.scan_lib}")
        results = scan_multiple_libraries(args.scan_lib)
        
        # Generate diagram if requested
        if args.diagram_three:
            for lib in args.scan_lib:
                print(f"🧬 Generating diagram for {lib}...")
                # Extract only the library name without the version
                lib_name = lib.split('==')[0] if '==' in lib else lib
                deps = scanner.extract_dependency_list(lib)
                diagram.generate_dependency_diagram(lib, deps)  # Pass lib complete to maintain version in the name
            return
        
        # Generate vulnerability diagram if requested
        if args.diagram_vuln_three:
            print("🕸️ Generating interactive vulnerability diagram in HTML...")
            utils.generate_html_from_diagram_data(results)
            return
        
        # Show detailed results in table
        mostrar_resultados_detallados(results)
        return

    # Scan specific libraries
    if args.scan_lib:
        print(f"📦 Scanning libraries: {args.scan_lib}")
        results = scanner.scan_specific_libs(args.scan_lib)
        
        # Generate diagram if requested
        if args.diagram_three:
            for lib in args.scan_lib:
                print(f"🧬 Generating diagram for {lib}...")
                    # Extract only the library name without the version
                lib_name = lib.split('==')[0] if '==' in lib else lib
                deps = scanner.extract_dependency_list(lib)
                diagram.generate_dependency_diagram(lib_name, deps)
            return
        
        # Generate vulnerability diagram if requested
        if args.diagram_vuln_three:
            print("🕸️ Generating interactive vulnerability diagram in HTML...")
            utils.generate_html_from_diagram_data(results)
            return

    # Scan requirements.txt file
    elif args.scan_req:
        print(f"📄 Scanning File: {args.scan_req}")
        results = scanner.scan_from_requirements(args.scan_req)
        
        # Generate vulnerability diagram if requested
        if args.diagram_vuln_three:
            print("🕸️ Generating interactive vulnerability diagram in HTML...")
            utils.generate_html_from_diagram_data(results)
            return

    else:
        parser.print_help()
        return

    # Show table if no output or GPT analysis was requested
    if not any([args.output, args.output_all, args.cyclonedx, args.spdx, args.swid, args.check_gpt]):
        # print("hello")
        mostrar_resultados_detallados(results)

    # Generate reports
    if args.output or args.output_all:
        if args.output_all or args.cyclonedx:
            formatter.to_cyclonedx(results)
        if args.output_all or args.spdx:
            formatter.to_spdx(results)
        if args.output_all or args.swid:
            formatter.to_swid(results)
        if args.output_all or args.output:
            formatter.to_json(results)

    # GPT analysis
    if args.check_gpt:
        token = args.gpt_token or os.getenv("OPENAI_API_KEY")
        if not token:
            print("❌ OpenAI token not provided.")
            return
        analyzer.analyze_with_gpt(results, token)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n🛑 Execution interrupted by user (Ctrl+C). Exiting gracefully...")
        sys.exit(0)

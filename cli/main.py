import sys
import os
import argparse
from core import scanner, formatter, analyzer, utils, diagram
from dotenv import load_dotenv

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


def main():
    load_dotenv()

    parser = argparse.ArgumentParser(
        description="🔍 vulnthree - Python library vulnerability scanning tool"
    )

    # Opciones de escaneo
    parser.add_argument("-sl", "--scan-lib", nargs='+', help="Scan one or more specific libraries.")
    parser.add_argument("-sr", "--scan-req", help="Scan a requirements.txt file.")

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

    args = parser.parse_args()

    results = {}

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
        from core.utils import get_resolved_dependencies_list
        all_deps = []

        for lib in args.resolved_tree:
            print(f"\n🔎 Resolving dependency tree {lib}...\n")
            resolved = get_resolved_dependencies_list(lib)

            if not resolved:
                print(f"⚠️  No dependencies were found for {lib}.")
                continue

            for dep in resolved:
                print(f"  ➤ {dep}")

            all_deps.append(lib)
            all_deps.extend(resolved)

        # Eliminar duplicados y ordenar
        all_deps = sorted(set(all_deps))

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

    if args.scan_resolved:
        results = scanner.scan_vulns_from_resolved_tree(args.scan_resolved)
        if results:
            utils.mostrar_tabla_resultados(results)
        return

    # Escaneo de librerías específicas
    if args.scan_lib:
        print(f"📦 Scanning libraries: {args.scan_lib}")
        results = scanner.scan_specific_libs(args.scan_lib)

    # Escaneo de archivo requirements.txt
    elif args.scan_req:
        print(f"📄 Scanning File: {args.scan_req}")
        results = scanner.scan_from_requirements(args.scan_req)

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

import sys
import os

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import argparse
from core import scanner, formatter, analyzer, utils
from dotenv import load_dotenv


def main():
    load_dotenv()

    parser = argparse.ArgumentParser(
        description="🔍 vulnthree - Herramienta de escaneo de vulnerabilidades en librerías de Python"
    )

    # Opciones de escaneo
    parser.add_argument("-sl", "--scan-lib", nargs='+', help="Escanea una o varias librerías específicas.")
    parser.add_argument("-sr", "--scan-req", help="Escanea un archivo requirements.txt.")

    # arbol de dependencias
    parser.add_argument("-dt", "--dependency-tree", nargs='+',
                        help="Muestra las dependencias declaradas de múltiples librerías (formato: nombre==versión)")

    parser.add_argument("-rt", "--resolved-tree", nargs='+',
                        help="Resuelve e imprime dependencias finales de múltiples librerías")

    parser.add_argument(
        "--scan-resolved",
        help="Resuelve dependencias e identifica vulnerabilidades en cada paquete (formato: flask==2.0)"
    )

    parser.add_argument(
        "--scan-after-resolve",
        action="store_true",
        help="Después de --resolved-tree, escanea vulnerabilidades de todas las dependencias resueltas"
    )

    # Opciones de salida
    parser.add_argument("-o", "--output", action="store_true", help="Habilita la generación de reporte.")
    parser.add_argument("-cdx", "--cyclonedx", action="store_true", help="Genera reporte en formato CycloneDX.")
    parser.add_argument("-spdx", "--spdx", action="store_true", help="Genera reporte en formato SPDX.")
    parser.add_argument("-swid", "--swid", action="store_true", help="Genera reporte en formato SWID.")
    parser.add_argument("-oa", "--output-all", action="store_true", help="Genera todos los formatos de salida.")

    # Análisis con ChatGPT
    parser.add_argument("-gpt", "--check-gpt", action="store_true", help="Analiza los resultados con ChatGPT.")
    parser.add_argument("-token", "--gpt-token", help="Token de API de OpenAI (opcional si usas .env).")

    args = parser.parse_args()

    results = {}

    # Árbol de dependencias
    if args.dependency_tree:
        for lib in args.dependency_tree:
            scanner.get_dependency_tree(lib)
        return

    if args.resolved_tree:
        from core.utils import get_resolved_dependencies_list
        all_deps = []

        for lib in args.resolved_tree:
            print(f"\n🔎 Resolviendo árbol de dependencias de {lib}...\n")
            resolved = get_resolved_dependencies_list(lib)

            if not resolved:
                print(f"⚠️  No se encontraron dependencias para {lib}.")
                continue

            for dep in resolved:
                print(f"  ➤ {dep}")

            # Agregar paquete raíz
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

            if args.check_gpt:
                token = args.gpt_token or os.getenv("OPENAI_API_KEY")
                if not token:
                    print("❌ Token de OpenAI no proporcionado.")
                    return
                analyzer.analyze_with_gpt(results, token)

            return

    if args.scan_resolved:
        results = scanner.scan_vulns_from_resolved_tree(args.scan_resolved)
        if results:
            utils.mostrar_tabla_resultados(results)
        return

    # Escaneo de librerías específicas
    if args.scan_lib:
        print(f"📦 Escaneando librerías: {args.scan_lib}")
        results = scanner.scan_specific_libs(args.scan_lib)

    # Escaneo de archivo requirements.txt
    elif args.scan_req:
        print(f"📄 Escaneando archivo: {args.scan_req}")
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
    main()

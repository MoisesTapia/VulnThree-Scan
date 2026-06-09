import sys
import os
import argparse

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core import scanner, formatter, analyzer, diagram
from core.utils import get_resolved_dependencies_list, generate_html_from_diagram_data, generate_dependency_diagram
from core.vulnerability_scanner import scan_multiple_libraries
from core.multi_db_formatter import mostrar_resumen_breve, mostrar_resultados_detallados
from dotenv import load_dotenv


def _detect_ci_environment():
    """Detect CI environment and return metadata dict, or None if not in CI."""
    if os.environ.get("GITHUB_ACTIONS"):
        return {
            "ci": "github_actions",
            "branch": os.environ.get("GITHUB_REF_NAME", ""),
            "commit": os.environ.get("GITHUB_SHA", ""),
            "repository": os.environ.get("GITHUB_REPOSITORY", ""),
            "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        }
    if os.environ.get("CODEBUILD_BUILD_ID"):
        return {
            "ci": "codebuild",
            "build_id": os.environ.get("CODEBUILD_BUILD_ID", ""),
            "branch": os.environ.get("CODEBUILD_WEBHOOK_HEAD_REF", ""),
            "commit": os.environ.get("CODEBUILD_RESOLVED_SOURCE_VERSION", ""),
        }
    if os.environ.get("GITLAB_CI"):
        return {
            "ci": "gitlab",
            "branch": os.environ.get("CI_COMMIT_BRANCH", ""),
            "commit": os.environ.get("CI_COMMIT_SHA", ""),
            "pipeline_id": os.environ.get("CI_PIPELINE_ID", ""),
            "project": os.environ.get("CI_PROJECT_PATH", ""),
        }
    if os.environ.get("CI"):
        return {"ci": "generic"}
    return None


def _results_to_push_payload(results):
    """Convert multi-source scan results to the flat list format expected by the push API."""
    payload_results = []
    packages_input_parts = []

    for lib_name, lib_data in results.items():
        version = lib_data.get("version", "unknown")
        packages_input_parts.append(
            f"{lib_name}=={version}" if version != "unknown" else lib_name
        )
        sources = lib_data.get("sources", {})
        for source_name, source_data in sources.items():
            if "error" in source_data:
                continue
            vulns = source_data.get("vulnerabilities", [])
            for vuln in vulns:
                severity_raw = vuln.get("severity")
                # Normalize severity to string
                severity = _normalize_severity_cli(severity_raw)
                cvss = _extract_cvss_cli(severity_raw)

                payload_results.append({
                    "package_name": lib_name,
                    "package_version": version,
                    "source": source_name,
                    "vuln_id": vuln.get("id") or vuln.get("title", "unknown"),
                    "severity": severity,
                    "cvss_score": cvss,
                    "summary": vuln.get("summary") or vuln.get("description", ""),
                    "details": vuln,
                })

    return payload_results, "\n".join(packages_input_parts)


def _normalize_severity_cli(severity_value):
    """Normalize severity to standard string for CLI push."""
    if severity_value is None:
        return "unknown"
    if isinstance(severity_value, dict):
        score = severity_value.get("score")
        if isinstance(score, str):
            s = score.lower()
            if s in ("critical", "high", "medium", "low"):
                return s
            try:
                score = float(score)
            except (ValueError, TypeError):
                return s if s else "unknown"
        if isinstance(score, (int, float)):
            if score >= 9.0:
                return "critical"
            elif score >= 7.0:
                return "high"
            elif score >= 4.0:
                return "medium"
            elif score > 0:
                return "low"
        return "unknown"
    if isinstance(severity_value, list):
        for item in severity_value:
            if isinstance(item, dict):
                return _normalize_severity_cli(item)
        return "unknown"
    if isinstance(severity_value, str):
        s = severity_value.lower()
        if s in ("critical", "high", "medium", "low"):
            return s
        try:
            return _normalize_severity_cli({"score": float(s)})
        except (ValueError, TypeError):
            return "unknown"
    return "unknown"


def _extract_cvss_cli(severity_value):
    """Extract numeric CVSS score from severity data."""
    if isinstance(severity_value, dict):
        score = severity_value.get("score")
        if isinstance(score, (int, float)):
            return float(score)
        if isinstance(score, str):
            try:
                return float(score)
            except (ValueError, TypeError):
                return None
    if isinstance(severity_value, list):
        for item in severity_value:
            if isinstance(item, dict):
                result = _extract_cvss_cli(item)
                if result is not None:
                    return result
    return None


def _generate_ci_reports(args, results):
    """Generate JUnit XML and/or SARIF reports if flags are set."""
    if not results:
        return

    # Build scan_data in the format expected by report generators
    scan_data = _build_scan_data_for_reports(results)

    if args.junit_xml:
        try:
            sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
            from web.reports.junit_generator import generate_junit_report
            content = generate_junit_report(scan_data)
            with open(args.junit_xml, "w") as f:
                f.write(content)
            print(f"JUnit XML report written to: {args.junit_xml}")
        except Exception as e:
            print(f"Error generating JUnit XML report: {e}", file=sys.stderr)

    if args.sarif:
        try:
            sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
            from web.reports.sarif_generator import generate_sarif_report
            content = generate_sarif_report(scan_data)
            with open(args.sarif, "w") as f:
                f.write(content)
            print(f"SARIF report written to: {args.sarif}")
        except Exception as e:
            print(f"Error generating SARIF report: {e}", file=sys.stderr)


def _build_scan_data_for_reports(results):
    """Convert multi-source scan results to the flat scan_data format used by generators."""
    flat_results = []
    for lib_name, lib_data in results.items():
        version = lib_data.get("version", "unknown")
        sources = lib_data.get("sources", {})
        for source_name, source_data in sources.items():
            if "error" in source_data:
                continue
            vulns = source_data.get("vulnerabilities", [])
            for vuln in vulns:
                severity_raw = vuln.get("severity")
                severity = _normalize_severity_cli(severity_raw)
                cvss = _extract_cvss_cli(severity_raw)
                flat_results.append({
                    "package_name": lib_name,
                    "package_version": version,
                    "source": source_name,
                    "vuln_id": vuln.get("id") or vuln.get("title", "unknown"),
                    "severity": severity,
                    "cvss_score": cvss,
                    "summary": vuln.get("summary") or vuln.get("description", ""),
                    "details": vuln,
                })

    return {
        "scan_id": 0,
        "scan_type": "cli",
        "status": "completed",
        "total_packages": len(results),
        "total_vulnerabilities": len(flat_results),
        "results": flat_results,
    }


def _push_to_portal(args, results):
    """Push scan results to the VulnThree portal if --push is specified."""
    if not args.push:
        return

    import json
    try:
        import urllib.request
        import urllib.error
    except ImportError:
        print("Error: urllib not available.", file=sys.stderr)
        sys.exit(1)

    api_token = args.api_token or os.environ.get("VULNTHREE_API_TOKEN")
    if not api_token:
        print(
            "Error: API token required for push. Use --api-token or set VULNTHREE_API_TOKEN env var.",
            file=sys.stderr,
        )
        sys.exit(1)

    portal_url = args.push.rstrip("/")

    # SSRF prevention: only allow http/https schemes
    from urllib.parse import urlparse
    parsed = urlparse(portal_url)
    if parsed.scheme not in ("http", "https"):
        print("Error: Portal URL must use http:// or https:// scheme.", file=sys.stderr)
        sys.exit(1)
    if not parsed.hostname:
        print("Error: Invalid portal URL.", file=sys.stderr)
        sys.exit(1)

    push_url = f"{portal_url}/api/v1/scans/push"

    payload_results, packages_input = _results_to_push_payload(results)
    ci_metadata = _detect_ci_environment()

    body = {
        "packages_input": packages_input,
        "results": payload_results,
    }
    if ci_metadata:
        body["ci_metadata"] = ci_metadata

    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        push_url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_token}",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req) as response:
            resp_data = json.loads(response.read().decode("utf-8"))
            scan_id = resp_data.get("id")
            scan_url = f"{portal_url}/scans/{scan_id}" if scan_id else portal_url
            print(f"Scan results pushed successfully. View at: {scan_url}")
    except urllib.error.HTTPError as e:
        error_body = e.read().decode("utf-8") if e.fp else ""
        print(f"Error pushing to portal (HTTP {e.code}): {error_body}", file=sys.stderr)
        sys.exit(1)
    except urllib.error.URLError as e:
        print(f"Error connecting to portal: {e.reason}", file=sys.stderr)
        sys.exit(1)

def main():
    load_dotenv()

    parser = argparse.ArgumentParser(
        description="🔍 vulnthree - Python library vulnerability scanning tool"
    )

    # Scan options
    parser.add_argument("-sl", "--scan-lib", nargs='+', help="Scan one or more specific libraries using multiple vulnerability databases (OSV, NVD, Snyk).")
    parser.add_argument("-sr", "--scan-req", help="Scan a requirements.txt file using multiple vulnerability databases (OSV, NVD, Snyk).")

    # Dependency tree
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

    # Portal push / CI integration
    parser.add_argument("--push", metavar="URL", help="Push scan results to VulnThree portal (e.g. http://localhost:5000).")
    parser.add_argument("--api-token", help="API token for portal authentication (also reads VULNTHREE_API_TOKEN env).")
    parser.add_argument("--junit-xml", metavar="FILE", help="Generate JUnit XML report at the given path.")
    parser.add_argument("--sarif", metavar="FILE", help="Generate SARIF v2.1.0 report at the given path.")

    # ChatGPT Analysis
    parser.add_argument("-gpt", "--check-gpt", action="store_true", help="Analyze the results with ChatGPT.")
    parser.add_argument("-token", "--gpt-token", help="OpenAI API Token (optional if you are using .env).")
    
    # License Analysis
    parser.add_argument("--check-licenses", nargs='*', help="Analyze software licenses of dependencies for compliance. Can specify packages directly (format: package==version or package).")
    parser.add_argument("--check-licenses-file", help="Analyze software licenses from a requirements file.")
    parser.add_argument("--check-licenses-pk", nargs='+', help="Analyze software licenses by fetching directly from PyPI (format: package==version or package).")

    args = parser.parse_args()

    results = {}

    # License analysis
    if args.check_licenses is not None:
        # Import license analysis module
        try:
            from core.license_analyzer import analyze_single_package, format_license_results
            
            # Determine which packages to analyze
            packages_to_analyze = []
            
            # If packages were specified directly with --check-licenses
            if args.check_licenses:
                packages_to_analyze.extend(args.check_licenses)
            
            # If packages were also specified with -sl/--scan-lib
            if args.scan_lib:
                packages_to_analyze.extend(args.scan_lib)
            
            if packages_to_analyze:
                # Analyze licenses of specified libraries
                license_results = []
                for lib in packages_to_analyze:
                    # Extract library name and version
                    if '==' in lib:
                        name, version = lib.split('==', 1)
                    else:
                        name, version = lib, None
                    
                    # Analyze license
                    result = analyze_single_package(name, version)
                    if result:
                        license_results.append(result)
                
                # Display results
                formatted_results = format_license_results(license_results)
                print(formatted_results)
                
                # If vulnerability scanning was not requested, exit here
                if not args.scan_lib:
                    return
            else:
                print("No packages specified for license analysis.")
                return
        except ImportError as e:
            print(f"License analysis module not available: {e}")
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
            if '==' in lib:
                name, version = lib.split('==', 1)
                print(f"{name}=={version}:")
                deps = scanner.extract_dependency_list(lib)
                for dep in deps:
                    print(f"  {dep}")
            else:
                print(f"{lib}:")
                deps = scanner.extract_dependency_list(lib)
                for dep in deps:
                    print(f"  {dep}")
        
        # Generate diagram if requested
        if args.diagram_three:
            for lib in args.dependency_tree:
                print(f"Generating diagram for {lib}...")
                generate_dependency_diagram(lib)
        return
    
    # Resolved tree
    if args.resolved_tree:
        all_deps = []

        for lib in args.resolved_tree:
            print(f"\nResolving dependency tree {lib}...\n")
            resolved = get_resolved_dependencies_list(lib)

            if not resolved:
                print(f"No dependencies were found for {lib}.")
                # Continue with the next library instead of stopping
                continue

            # Verify if resolved is a dictionary or a list
            if isinstance(resolved, dict):
                # Convert the dictionary of dependencies into a list
                resolved_list = []
                for dep_name, dep_info in resolved.items():
                    if dep_name != lib:  # Skip the root package
                        resolved_list.append(f"{dep_name}=={dep_info['version']}")
            else:
                # If it's already a list, use it directly
                resolved_list = resolved

            # Show resolved dependencies
            if resolved_list:
                print(f"\nResolved dependencies found for {lib}:")
                for dep in resolved_list:
                    print(f"  {dep}")
            else:
                print(f"\nNo resolved dependencies found for {lib}.")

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
            print("\nScanning vulnerabilities for all resolved dependencies...\n")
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
                    print("No OpenAI API key found. Set the OPENAI_API_KEY environment variable.")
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

    # Scan specific libraries
    if args.scan_lib:
        print(f"Scanning libraries with multiple databases: {args.scan_lib}")
        results = scan_multiple_libraries(args.scan_lib)
        
        # Generate diagram if requested
        if args.diagram_three:
            for lib in args.scan_lib:
                print(f"Generating diagram for {lib}...")
                # Extract only the library name without the version
                lib_name = lib.split('==')[0] if '==' in lib else lib
                deps = scanner.extract_dependency_list(lib)
                diagram.generate_dependency_diagram(lib, deps)  # Pass lib complete to maintain version in the name
            return
        
        # Generate vulnerability diagram if requested
        if args.diagram_vuln_three:
            print("Generating interactive vulnerability diagram in HTML...")
            generate_html_from_diagram_data(results)
            return
        
        # Show detailed results in table
        mostrar_resultados_detallados(results)

        # CI report generation and portal push
        _generate_ci_reports(args, results)
        _push_to_portal(args, results)
        return

    # Scan requirements.txt file
    if args.scan_req:
        print(f"Scanning File: {args.scan_req}")
        results = scanner.scan_from_requirements(args.scan_req)
        
        # Generate vulnerability diagram if requested
        if args.diagram_vuln_three:
            print("Generating interactive vulnerability diagram in HTML...")
            generate_html_from_diagram_data(results)
            return

    else:
        parser.print_help()
        return

    # Show table if no output or GPT analysis was requested
    if not any([args.output, args.output_all, args.cyclonedx, args.spdx, args.swid, args.check_gpt]):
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
            print("OpenAI token not provided.")
            return
        analyzer.analyze_with_gpt(results, token)

    # CI report generation and portal push
    _generate_ci_reports(args, results)
    _push_to_portal(args, results)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nExecution interrupted by user (Ctrl+C). Exiting gracefully...")
        sys.exit(0)

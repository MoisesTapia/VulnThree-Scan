import sys
import os
import argparse
import json
from dataclasses import asdict
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core import __version__, scanner, formatter, analyzer, diagram
from core.utils import generate_html_from_diagram_data, generate_dependency_diagram
from core.dependencies import declared_dependency_names, describe_artifact, resolve_dependencies
from core.vulnerability_scanner import scan_multiple_libraries
from core.multi_db_formatter import mostrar_resumen_breve, mostrar_resultados_detallados
from core.scan_contract import coverage_status, flatten_results, result_coverage
from core.severity import normalize_severity as _normalize_severity_cli, extract_cvss_score as _extract_cvss_cli
from dotenv import load_dotenv
from packaging.utils import canonicalize_name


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


def _write_dependency_report(path, resolutions, kind):
    records = [{
        "kind": kind,
        "requested": {"name": result.requested_name, "version": result.requested_version},
        "artifact": asdict(result.root),
        "declared_dependencies": declared_dependency_names(result),
        "dependencies": [
            dict(asdict(item), declared_dependencies=list(dict(result.artifact_declarations).get(
                canonicalize_name(item.name), ())))
            for item in result.dependencies
        ],
    } for result in resolutions]
    with open(path, "w", encoding="utf-8") as report:
        json.dump({"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
                   "resolutions": records}, report, ensure_ascii=False, indent=2)
        report.write("\n")
    print(f"Dependency report written to: {path}")


def _results_to_push_payload(results, composer_graph=None):
    """Convert multi-source scan results to the flat list format expected by the push API."""
    payload_results = _build_scan_data_for_reports(results)["results"]
    packages_input_parts = []

    for lib_name, lib_data in results.items():
        version = lib_data.get("version", "unknown")
        packages_input_parts.append(
            f"{lib_name}=={version}" if version != "unknown" else lib_name
        )

    if results and all(data.get("ecosystem") == "composer" for data in results.values()):
        from core.composer import composer_lock_snapshot
        packages = [{"name": name, "version": data["version"], "scope": data["scope"]}
                    for name, data in results.items()]
        return payload_results, composer_lock_snapshot(packages, composer_graph)
    return payload_results, "\n".join(packages_input_parts)


def _generate_ci_reports(args, results):
    """Generate JUnit XML and/or SARIF reports if flags are set."""
    # Build scan_data in the format expected by report generators
    scan_data = _build_scan_data_for_reports(results)

    if args.junit_xml:
        try:
            from core.junit_generator import generate_junit_report
            content = generate_junit_report(scan_data)
            with open(args.junit_xml, "w") as f:
                f.write(content)
            print(f"JUnit XML report written to: {args.junit_xml}")
        except (OSError, TypeError, ValueError) as e:
            raise RuntimeError(f"Error generating JUnit XML report: {e}") from e

    if args.sarif:
        try:
            from core.sarif_generator import generate_sarif_report
            content = generate_sarif_report(scan_data)
            with open(args.sarif, "w") as f:
                f.write(content)
            print(f"SARIF report written to: {args.sarif}")
        except (OSError, TypeError, ValueError) as e:
            raise RuntimeError(f"Error generating SARIF report: {e}") from e


def _build_scan_data_for_reports(results):
    """Convert scanner results to the flat scan_data format used by generators."""
    flat_results = []
    coverage = result_coverage(results)
    for lib_name, lib_data in flatten_results(results).items():
        version = lib_data.get("version", "unknown")
        for vuln in lib_data["vulnerabilities"]:
            severity_raw = vuln.get("severity")
            flat_results.append({
                "package_name": lib_name,
                "package_version": version,
                "source": vuln["source"],
                "vuln_id": vuln.get("id") or vuln.get("title", "unknown"),
                "severity": _normalize_severity_cli(severity_raw),
                "cvss_score": _extract_cvss_cli(severity_raw),
                "summary": vuln.get("summary") or vuln.get("description", ""),
                "details": vuln,
            })

    return {
        "scan_id": 0,
        "scan_type": "cli",
        "status": coverage_status(coverage),
        "coverage": coverage,
        "total_packages": len(results),
        "total_vulnerabilities": len(flat_results),
        "results": flat_results,
    }


def _validate_portal_url(url):
    from urllib.parse import urlsplit

    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid portal URL.") from exc
    if (parsed.scheme not in ("http", "https") or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or "?" in url or "#" in url or any(char.isspace() for char in url)
            or (port is not None and port == 0)):
        raise ValueError("Portal URL must be an HTTP(S) URL without credentials, query, or fragment.")
    if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise ValueError("HTTPS is required for remote portal connections.")
    return url.rstrip("/")


def _push_to_portal(args, results):
    """Push scan results to the VulnThree portal if --push is specified."""
    if not args.push:
        return

    import requests

    api_token = args.api_token or os.environ.get("VULNTHREE_API_TOKEN")
    if not api_token:
        print(
            "Error: API token required for push. Use --api-token or set VULNTHREE_API_TOKEN env var.",
            file=sys.stderr,
        )
        sys.exit(1)

    try:
        portal_url = _validate_portal_url(args.push)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    push_url = f"{portal_url}/api/v1/scans/push"

    payload_results, packages_input = _results_to_push_payload(results, getattr(args, "_composer_graph", None))
    ci_metadata = _detect_ci_environment()

    body = {
        "packages_input": packages_input,
        "results": payload_results,
        "coverage": result_coverage(results),
    }
    if results and all(data.get("ecosystem") == "composer" for data in results.values()):
        body["ecosystem"] = "composer"
    if ci_metadata:
        body["ci_metadata"] = ci_metadata

    try:
        with requests.post(
            push_url, json=body, headers={"Authorization": f"Bearer {api_token}"},
            timeout=20, allow_redirects=False,
        ) as response:
            if 300 <= response.status_code < 400:
                print("Error pushing to portal: redirects are not allowed.", file=sys.stderr)
                sys.exit(1)
            if not 200 <= response.status_code < 300:
                print(f"Error pushing to portal (HTTP {response.status_code}): {response.text}", file=sys.stderr)
                sys.exit(1)
            try:
                resp_data = response.json()
            except ValueError:
                print("Error pushing to portal: invalid JSON response.", file=sys.stderr)
                sys.exit(1)
            if not isinstance(resp_data, dict):
                print("Error pushing to portal: invalid response format.", file=sys.stderr)
                sys.exit(1)
            scan_id = resp_data.get("id")
            scan_url = f"{portal_url}/scans/{scan_id}" if scan_id else portal_url
            print(f"Scan results pushed successfully. View at: {scan_url}")
    except requests.Timeout:
        print("Error connecting to portal: request timed out; delivery is unknown.", file=sys.stderr)
        sys.exit(1)
    except requests.RequestException as exc:
        print(f"Error connecting to portal ({type(exc).__name__}).", file=sys.stderr)
        sys.exit(1)


def _finish_scan(args, results, always_show=False):
    """Display, export and push results without hiding incomplete coverage."""
    formatted = flatten_results(results)
    if always_show or not any([args.output, args.output_all, args.cyclonedx,
                               args.spdx, args.swid, args.check_gpt]):
        mostrar_resultados_detallados(results)

    if any([args.output, args.output_all, args.cyclonedx, args.spdx, args.swid]):
        if args.output_all or args.cyclonedx:
            cdx_data = {
                name: {**data, "vulnerabilities": [
                    {**vuln, "raw_severity": vuln.get("severity"),
                     "severity": _normalize_severity_cli(vuln.get("severity"))}
                    for vuln in data["vulnerabilities"]
                ]}
                for name, data in formatted.items()
            }
            formatter.to_cyclonedx(cdx_data)
        if args.output_all or args.spdx:
            formatter.to_spdx(formatted)
        if args.output_all or args.swid:
            formatter.to_swid(formatted)
        if args.output_all or args.output:
            formatter.to_json(formatted)

    if args.check_gpt:
        token = args.gpt_token or os.getenv("OPENAI_API_KEY")
        if not token:
            print("OpenAI token not provided.", file=sys.stderr)
            raise SystemExit(2)
        analyzer.analyze_with_gpt(formatted, token)

    _generate_ci_reports(args, results)
    _push_to_portal(args, results)
    if coverage_status(result_coverage(results)) != "completed":
        print("Scan incomplete: one or more sources failed or no packages were analyzed.", file=sys.stderr)
        raise SystemExit(2)
    if args.fail_on != "none":
        severity_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        threshold = severity_order.get(args.fail_on, 0)
        if any(
            args.fail_on == "all" or severity_order.get(_normalize_severity_cli(vuln.get("severity")), 0) >= threshold
            for package in formatted.values() for vuln in package["vulnerabilities"]
        ):
            print(f"Scan findings meet the --fail-on {args.fail_on} policy.", file=sys.stderr)
            raise SystemExit(1)


def _compare_via_portal(url, token, payload):
    import json

    import requests

    url = _validate_portal_url(url)
    if not token:
        raise ValueError("A write-capable API token is required for portal comparison.")
    try:
        with requests.post(
            url + "/api/v1/versions/compare",
            headers={"Authorization": f"Bearer {token}"},
            json=payload, timeout=(5, 115), stream=True, allow_redirects=False,
        ) as response:
            if response.status_code != 200:
                raise RuntimeError(f"Portal comparison failed (HTTP {response.status_code}).")
            chunks = []
            size = 0
            for chunk in response.iter_content(chunk_size=65536):
                size += len(chunk)
                if size > 20 * 1024 * 1024:
                    raise ValueError("Portal comparison response exceeds the 20MB limit.")
                chunks.append(chunk)
            return json.loads(b"".join(chunks))
    except requests.RequestException as exc:
        raise RuntimeError(f"Portal request failed ({type(exc).__name__}).") from exc


def _compare_versions(args):
    import json
    from contextlib import redirect_stdout

    from core.requirements import parse_pinned_requirements
    from core.version_comparison import compare_versions, latest_pypi_versions

    if "\n" in args.compare_versions or "\r" in args.compare_versions:
        raise ValueError("Provide exactly one package in name==version format.")
    packages = parse_pinned_requirements(args.compare_versions)
    if len(packages) != 1:
        raise ValueError("Provide exactly one package in name==version format.")
    package, current = packages[0]
    payload = {"package": package, "current_version": current}
    if args.recommend_versions:
        payload["recommend"] = True
    else:
        payload["target_versions"] = args.target_versions

    if args.portal:
        token = args.api_token or os.getenv("VULNTHREE_API_TOKEN")
        result = _compare_via_portal(args.portal, token, payload)
    else:
        with redirect_stdout(sys.stderr):
            targets = latest_pypi_versions(package, current) if args.recommend_versions else args.target_versions
            if not targets:
                raise ValueError("No newer stable PyPI versions found.")
            result = compare_versions(package, current, targets)

    if (not isinstance(result, dict) or not isinstance(result.get("complete"), bool)
            or not isinstance(result.get("current"), dict)
            or not isinstance(result.get("candidates"), list)
            or not isinstance(result.get("package"), str)):
        raise ValueError("Comparison returned an invalid response.")
    print(json.dumps(result, indent=2))
    if not result["complete"]:
        print("Comparison incomplete; differences may be indeterminate.", file=sys.stderr)
        raise SystemExit(2)


def main():
    try:
        return _main()
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


def _main():
    load_dotenv()

    parser = argparse.ArgumentParser(
        description="🔍 vulnthree - Python library vulnerability scanning tool"
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    # Scan options
    parser.add_argument("-sl", "--scan-lib", nargs='+', help="Scan one or more specific libraries using multiple vulnerability databases (OSV, NVD, Snyk).")
    parser.add_argument("-sr", "--scan-req", help="Scan pinned requirements using OSV.")
    parser.add_argument("--composer-lock", metavar="FILE", help="Scan a Composer lockfile using OSV Packagist.")
    parser.add_argument("--compare-versions", metavar="PACKAGE==VERSION",
                        help="Compare package versions using OSV.")
    versions = parser.add_mutually_exclusive_group()
    versions.add_argument("--target-versions", nargs="+", metavar="VERSION",
                          help="Compare with one to five exact target versions.")
    versions.add_argument("--recommend-versions", action="store_true",
                          help="Compare up to five recent stable releases from PyPI.")
    parser.add_argument("--portal", metavar="URL", help="Request the comparison via the portal API.")

    # Dependency tree
    parser.add_argument("-dt", "--dependency-tree", nargs='+',
                        help="Displays declared dependencies of multiple libraries (format: name==version)")

    parser.add_argument("-rt", "--resolved-tree", nargs='+',
                        help="Resolves and prints final dependencies of multiple libraries")

    parser.add_argument("--dependency-report", metavar="FILE",
                        help="Write dependency resolution and artifact provenance as JSON.")

    parser.add_argument("--allow-unsafe-build", action="store_true",
                        help="Allow pip dependency resolution, which may execute untrusted package code.")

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
    parser.add_argument("--fail-on", choices=("none", "all", "low", "medium", "high", "critical"),
                        default="none", help="Exit 1 if findings meet this severity policy (default: none).")

    # ChatGPT Analysis
    parser.add_argument("-gpt", "--check-gpt", action="store_true", help="Analyze the results with ChatGPT.")
    parser.add_argument("-token", "--gpt-token", help="OpenAI API Token (optional if you are using .env).")
    
    # License Analysis
    parser.add_argument("--check-licenses", nargs='*', help="Analyze software licenses of dependencies for compliance. Can specify packages directly (format: package==version or package).")
    parser.add_argument("--check-licenses-file", help="Analyze software licenses from a requirements file.")
    parser.add_argument("--check-licenses-pk", nargs='+', help="Analyze software licenses by fetching directly from PyPI (format: package==version or package).")

    args = parser.parse_args()

    if args.composer_lock and any((args.scan_lib, args.scan_req, args.dependency_tree, args.resolved_tree,
                                   args.scan, args.compare_versions, args.check_licenses is not None,
                                   args.check_licenses_file, args.check_licenses_pk,
                                   args.diagram_three, args.diagram_vuln_three)):
        parser.error("--composer-lock cannot be combined with other scan, dependency, diagram or license modes")

    uses_pip_resolution = bool(args.dependency_tree or args.resolved_tree
                               or (args.scan_lib and args.diagram_three))
    if uses_pip_resolution and not args.allow_unsafe_build:
        parser.error("Dependency resolution may execute package code. Use --allow-unsafe-build only for trusted packages.")
    if uses_pip_resolution:
        print("WARNING: pip may execute package code during dependency resolution.", file=sys.stderr)

    if args.dependency_report:
        if bool(args.dependency_tree) == bool(args.resolved_tree):
            parser.error("--dependency-report requires exactly one of --dependency-tree or --resolved-tree")
        if any((args.compare_versions, args.check_licenses is not None,
                args.check_licenses_file, args.check_licenses_pk)):
            parser.error("--dependency-report cannot be combined with comparison or license analysis")

    if args.compare_versions:
        if not (args.target_versions or args.recommend_versions):
            parser.error("--compare-versions requires --target-versions or --recommend-versions")
        if any((args.scan_lib, args.scan_req, args.dependency_tree, args.resolved_tree,
                args.scan, args.diagram_three, args.diagram_vuln_three, args.output, args.output_all,
                args.cyclonedx, args.spdx, args.swid, args.check_gpt, args.check_licenses is not None,
                args.check_licenses_file, args.check_licenses_pk, args.push, args.junit_xml, args.sarif,
                args.fail_on != "none")):
            parser.error("Version comparison cannot be combined with scan, export, or AI options")
        return _compare_versions(args)
    if args.target_versions or args.recommend_versions or args.portal:
        parser.error("--target-versions, --recommend-versions, and --portal require --compare-versions")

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
        resolutions = []
        for lib in args.dependency_tree:
            result = resolve_dependencies(lib, include_transitive=False, allow_unsafe_build=True)
            deps = declared_dependency_names(result)
            resolutions.append(result)
            print(f"Requested: {result.requested_name}=={result.requested_version}")
            print(f"Resolved: {describe_artifact(result.root)}")
            for dep in deps:
                print(f"  {dep}")

        if args.dependency_report:
            _write_dependency_report(args.dependency_report, resolutions, "declared")
        
        # Generate diagram if requested
        if args.diagram_three:
            for result in resolutions:
                root = f"{result.root.name}=={result.root.version}"
                print(f"Generating diagram for {root}...")
                generate_dependency_diagram(root, declared_dependency_names(result))
        return
    
    # Resolved tree
    if args.resolved_tree:
        all_deps = []
        resolutions = []

        for lib in args.resolved_tree:
            print(f"\nResolving dependency tree {lib}...\n")
            resolution = resolve_dependencies(lib, allow_unsafe_build=True)
            resolutions.append(resolution)
            print(f"Requested: {resolution.requested_name}=={resolution.requested_version}")
            print(f"Resolved: {describe_artifact(resolution.root)}")
            root = f"{resolution.root.name}=={resolution.root.version}"
            resolved_list = [f"{item.name}=={item.version}" for item in resolution.dependencies]

            if not resolved_list:
                print(f"No dependencies were found for {lib}.")
                if root not in all_deps:
                    all_deps.append(root)
                continue

            # Show resolved dependencies
            if resolved_list:
                print(f"\nResolved dependencies found for {lib}:")
                for artifact in resolution.dependencies:
                    print(f"  {describe_artifact(artifact)}")
            else:
                print(f"\nNo resolved dependencies found for {lib}.")

            # Add the main library and its dependencies to the list
            # Only if they are not already in the list to avoid duplicates
            if root not in all_deps:
                all_deps.append(root)
            for dep in resolved_list:
                if dep not in all_deps:
                    all_deps.append(dep)

        # Sort alphabetically
        all_deps = sorted(all_deps)

        if args.dependency_report:
            _write_dependency_report(args.dependency_report, resolutions, "resolved")

        # If vulnerability scanning was requested, do it now
        if args.scan:
            print("\nScanning vulnerabilities for all resolved dependencies...\n")
            results = scanner.scan_specific_libs(all_deps)
            _finish_scan(args, results)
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
                deps = scanner.extract_dependency_list(lib, allow_unsafe_build=True)
                diagram.generate_dependency_diagram(lib, deps)  # Pass lib complete to maintain version in the name
        
        # Generate vulnerability diagram if requested
        if args.diagram_vuln_three:
            print("Generating interactive vulnerability diagram in HTML...")
            generate_html_from_diagram_data(results)
        
        _finish_scan(args, results, always_show=True)
        return

    # Scan requirements.txt file
    if args.composer_lock:
        from core.composer import MAX_COMPOSER_BYTES, composer_dependencies, parse_composer_lock

        with open(args.composer_lock, "rb") as file:
            raw = file.read(MAX_COMPOSER_BYTES + 1)
        packages = parse_composer_lock(raw)
        args._composer_graph = composer_dependencies(raw)
        results = scanner.scan_composer_packages(packages)
    elif args.scan_req:
        print(f"Scanning File: {args.scan_req}")
        results = scanner.scan_from_requirements(args.scan_req)
        
        # Generate vulnerability diagram if requested
        if args.diagram_vuln_three:
            print("Generating interactive vulnerability diagram in HTML...")
            from core.scan_contract import normalize_results
            generate_html_from_diagram_data(normalize_results(results))

    else:
        parser.print_help()
        return

    _finish_scan(args, results)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nExecution interrupted by user (Ctrl+C). Exiting gracefully...")
        sys.exit(130)

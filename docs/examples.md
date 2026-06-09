# CLI Command Examples

All commands are executed from the project root as `python cli/main.py [options]`.

---

## Scanning Libraries

### Scan a single library

```bash
python cli/main.py -sl flask==2.0.0
```

Queries all three vulnerability databases (OSV, NVD, and Snyk) for the specified library and version. Displays a table with all vulnerabilities found, including ID, severity, and associated CVEs. Does not require API keys to work (OSV is free, NVD and Snyk use public fallbacks). Results are displayed directly in the terminal. If the databases were already queried previously, it uses local cache to speed up the response.

Dependencies: None. Standalone command.

---

### Scan multiple libraries

```bash
python cli/main.py -sl flask==2.0.0 django==3.2.0 requests==2.25.0
```

Scans multiple libraries in a single execution. Each library is queried sequentially against OSV, NVD, and Snyk. Displays a results table per library with its vulnerabilities. Useful for quickly auditing a set of dependencies without needing a requirements.txt file. The input format is always `name==version`. If a library has no vulnerabilities, it is indicated with a clean message.

Dependencies: None. Standalone command.

---

### Scan from requirements.txt

```bash
python cli/main.py -sr requirements.txt
```

Reads a requirements.txt file and scans all libraries listed in `name==version` format. Ignores empty lines, comments (`#`), and entries without a pinned version. Validates that the file exists, has read permissions, and does not exceed 10MB. Shows a summary at the end indicating how many libraries were scanned and how many lines were skipped. Uses the same multi-database logic as `-sl`.

Dependencies: Requires a `requirements.txt` file with pinned versions (format `name==version`).

---

## Dependency Analysis

### Show declared dependencies

```bash
python cli/main.py -dt flask==2.0.0
```

Downloads the package from PyPI (without installing it) and extracts the list of declared dependencies from its metadata (`Requires-Dist`). These are the direct dependencies as declared by the package author, without resolving versions or sub-dependencies. Useful for understanding what a package needs at the first level. Uses a temporary directory for the download and cleans it up automatically.

Dependencies: Requires internet connection to PyPI to download the package.

---

### Show declared dependencies of multiple libraries

```bash
python cli/main.py -dt flask==2.0.0 django==3.2.0
```

Same as above but for multiple libraries. Shows the declared dependencies of each one sequentially. Useful for comparing what dependencies different packages share. Does not resolve versions; only shows what each package declares in its metadata.

Dependencies: Requires internet connection to PyPI.

---

### Resolve full dependency tree

```bash
python cli/main.py -rt flask==2.0.0
```

Creates a temporary virtualenv, runs `pip install --dry-run --report` and extracts the complete tree of resolved dependencies with exact versions. Unlike `-dt`, this resolves the entire chain of sub-dependencies recursively, showing exactly what would be installed. The virtualenv is automatically deleted when done. Has a 300-second timeout to prevent hangs.

Dependencies: Requires internet connection to PyPI. Uses `pip` internally.

---

### Resolve tree + scan vulnerabilities

```bash
python cli/main.py -rt flask==2.0.0 django==3.2.0 --scan
```

First resolves the complete dependency tree of the specified libraries (same as `-rt`), then scans vulnerabilities in ALL resolved dependencies (not just direct ones). This gives a complete view of the project's attack surface, including transitive dependencies that might be vulnerable. Displays results in a table.

Dependencies: Requires internet for PyPI and vulnerability databases. Combines `--scan` flag with `-rt`.

---

### Resolve tree + scan + export all formats

```bash
python cli/main.py -rt flask==2.0.0 --scan -oa
```

Combines dependency tree resolution, vulnerability scanning, and report generation in all available formats (JSON, CycloneDX, SPDX, SWID). Reports are saved to the `reports/` folder. This is the most complete command for generating security documentation for a project.

Dependencies: Combines `-rt`, `--scan`, and `-oa`. Requires internet connection.

---

## Report Generation

### Generate JSON report

```bash
python cli/main.py -sl flask==2.0.0 -o
```

Scans the library and, in addition to showing results in the terminal, generates a JSON file with all data at `reports/vulnthree_report.json`. The JSON includes version, vulnerabilities, severities, references, and aliases for each scanned library. Useful for automated processing or integration with other tools.

Dependencies: Requires `-sl` or `-sr` to have data to export.

---

### Generate CycloneDX report

```bash
python cli/main.py -sl flask==2.0.0 -cdx
```

Generates a report in CycloneDX format (JSON v1.5), an industry standard for Software Bill of Materials (SBOM). Includes components, vulnerabilities with CVSS ratings, and references. Saved as `reports/vulnthree_cyclonedx.cdx.json`. Accepted by tools like Dependency-Track, Anchore, and OWASP.

Dependencies: Requires `-sl` or `-sr` to have data to export.

---

### Generate SPDX report

```bash
python cli/main.py -sl flask==2.0.0 -spdx
```

Generates a report in SPDX v2.2 format (JSON), another standard for documenting software components and their licenses. Includes packages with their versions and associated vulnerabilities. Saved as `reports/vulnthree_spdx.spdx.json`. Required by some government regulations and supply chain policies.

Dependencies: Requires `-sl` or `-sr` to have data to export.

---

### Generate SWID XML report

```bash
python cli/main.py -sl flask==2.0.0 -swid
```

Generates a report in SWID (Software Identification Tags) format as XML. This is an ISO standard (ISO/IEC 19770-2) for identifying installed software. Includes tags per package with their vulnerabilities as links. Saved as `reports/vulnthree_swid.swid.xml`.

Dependencies: Requires `-sl` or `-sr` to have data to export.

---

### Generate all formats at once

```bash
python cli/main.py -sl flask==2.0.0 django==3.2.0 -oa
```

Generates all four report formats (JSON, CycloneDX, SPDX, SWID) in a single execution. All are saved to the `reports/` folder. Equivalent to using `-o -cdx -spdx -swid` together. This is the fastest way to generate all the security documentation needed for audits or compliance.

Dependencies: Requires `-sl` or `-sr` to have data to export.

---

## Visualization

### Generate PNG dependency diagram (requires graphviz)

```bash
python cli/main.py -sl flask==2.0.0 -d
```

Scans the library, extracts its declared dependencies, and generates a PNG diagram using Graphviz. The diagram shows the root package connected to its direct dependencies as a directed graph. Saved in `reports/`. Requires Graphviz to be installed on the system (`brew install graphviz` on macOS or `apt install graphviz` on Linux).

Dependencies: Requires `-sl` to specify libraries. Requires Graphviz installed on the system.

---

### Generate dependency diagram for declared tree

```bash
python cli/main.py -dt flask==2.0.0 -d
```

Combines declared dependency extraction (`-dt`) with PNG diagram generation (`-d`). First shows dependencies as text, then generates the visual diagram. Useful for quickly documenting the dependency architecture of a package.

Dependencies: Requires Graphviz installed. Uses `-dt` + `-d` together.

---

### Generate interactive HTML vulnerability diagram

```bash
python cli/main.py -sl flask==2.0.0 django==3.2.0 -dv
```

Scans the libraries against all three databases and generates an interactive HTML diagram using D3.js. The diagram shows nodes for libraries (blue), dependencies (orange), and vulnerabilities (red) with connections between them. You can zoom, drag nodes, and hover for details. Saved as `reports/vuln_diagram.html` and opens in any browser.

Dependencies: Requires `-sl` to specify libraries. No additional software required (D3.js loads from CDN).

---

### Scan requirements + HTML vulnerability diagram

```bash
python cli/main.py -sr requirements.txt -dv
```

Reads the requirements.txt file, scans all libraries for vulnerabilities, and generates the interactive HTML diagram with the results. Combines file scanning with visualization. Useful for getting a visual overview of the complete project's security posture.

Dependencies: Requires a valid requirements.txt file. Uses `-sr` + `-dv` together.

---

## License Analysis

### Analyze licenses of specified packages

```bash
python cli/main.py --check-licenses flask==2.0.0 requests
```

Analyzes the licenses of specified libraries to verify compliance. Shows package name, version, detected license type, and classification (permissive, copyleft, restrictive, unknown). Useful for verifying that project dependencies are compatible with the project's own license. Accepts format with or without version.

Dependencies: None additional. Standalone command.

---

### Analyze combined with scan-lib

```bash
python cli/main.py --check-licenses -sl flask==2.0.0
```

Combines license analysis with vulnerability scanning. First shows the license analysis, then proceeds to scan vulnerabilities for the same libraries. Useful when you want a complete analysis (security + compliance) in a single execution.

Dependencies: Uses `--check-licenses` + `-sl` together.

---

### Analyze licenses from a requirements file

```bash
python cli/main.py --check-licenses-file requirements.txt
```

Reads a requirements.txt file and analyzes the licenses of all listed packages. Shows a summary with each license's classification. Useful for project-wide compliance audits. Terminates after analysis (does not scan for vulnerabilities).

Dependencies: Requires a valid requirements.txt file.

---

### Analyze licenses fetching directly from PyPI

```bash
python cli/main.py --check-licenses-pk flask==2.0.0 requests django
```

Queries the PyPI API directly to obtain license information, without needing to have the packages installed locally. Accepts multiple packages with or without specific version. If no version is specified, queries the latest available version. More accurate than local analysis since it gets metadata directly from the registry.

Dependencies: Requires internet connection to PyPI.

---

### Analyze latest version from PyPI (no version pinning)

```bash
python cli/main.py --check-licenses-pk flask requests
```

Same as above but without specifying versions. Queries the latest available version of each package on PyPI and shows its license. Useful for quickly verifying the licenses of packages you plan to add to your project.

Dependencies: Requires internet connection to PyPI.

---

## AI Analysis (ChatGPT)

### Analyze with API key from .env

```bash
python cli/main.py -sl flask==2.0.0 -gpt
```

Scans the library and sends the results to the OpenAI API (ChatGPT) for detailed analysis. ChatGPT analyzes each vulnerability and provides: how it affects the application, potential risks, and suggested remediations. The API key is read from the `.env` file (variable `OPENAI_API_KEY`). Requires an OpenAI account with available credits.

Dependencies: Requires `-sl` or `-sr` for data. Requires `OPENAI_API_KEY` in `.env`.

---

### Analyze with explicit token

```bash
python cli/main.py -sl flask==2.0.0 -gpt -token sk-your-key-here
```

Same as above but passing the API key directly as an argument instead of reading it from `.env`. Useful in CI/CD or when you don't want to create a `.env` file. The token is passed with the `-token` or `--gpt-token` flag.

Dependencies: Requires `-sl` or `-sr` for data. Requires a valid OpenAI token.

---

### Resolve tree + scan + AI analysis

```bash
python cli/main.py -rt flask==2.0.0 --scan -gpt
```

The most complete command: resolves the dependency tree, scans vulnerabilities in all dependencies (direct and transitive), and sends everything to ChatGPT for analysis. Provides a complete risk assessment with specific remediations for each vulnerability found across the entire dependency tree.

Dependencies: Combines `-rt`, `--scan`, and `-gpt`. Requires internet and `OPENAI_API_KEY`.

---

## Combined Commands

### Full workflow: scan + all reports + diagram

```bash
python cli/main.py -sl flask==2.0.0 django==3.2.0 requests==2.25.0 -oa
python cli/main.py -sl flask==2.0.0 django==3.2.0 -dv
```

Two separate commands that together give the most complete analysis: first scans and generates all SBOM reports, then generates the interactive HTML diagram. They are run separately because `-oa` and `-dv` produce different outputs. When done, you'll have in `reports/`: JSON, CycloneDX, SPDX, SWID, and the HTML diagram.

Dependencies: First command uses `-sl` + `-oa`. Second command uses `-sl` + `-dv`.

---

### Resolve tree + scan + all formats

```bash
python cli/main.py -rt flask==2.0.0 django==3.2.0 --scan -oa
```

Resolves dependencies for both libraries, scans vulnerabilities in all resolved dependencies (including transitive ones), and generates reports in all formats. This is the most thorough way to document the security of a set of dependencies including their entire chain.

Dependencies: Combines `-rt`, `--scan`, and `-oa`. Requires internet connection.

---

### Scan from file + reports

```bash
python cli/main.py -sr requirements.txt -o
python cli/main.py -sr requirements.txt -cdx -spdx
python cli/main.py -sr requirements.txt -oa
```

Three variants of file-based scanning with different outputs. The first generates JSON only, the second generates CycloneDX + SPDX, and the third generates all formats. Choose based on what your CI/CD pipeline or audit needs.

Dependencies: Requires a requirements.txt file. Output flags (`-o`, `-cdx`, `-spdx`, `-oa`) are combinable with `-sr`.

---

## Flag Combinations Quick Reference

| Use case | Command |
|----------|---------|
| Basic scan | `-sl lib==ver` |
| Scan file | `-sr file.txt` |
| Scan + JSON | `-sl lib==ver -o` |
| Scan + all formats | `-sl lib==ver -oa` |
| Dependency tree | `-dt lib==ver` |
| Resolve tree | `-rt lib==ver` |
| Resolve + scan | `-rt lib==ver --scan` |
| Resolve + scan + reports | `-rt lib==ver --scan -oa` |
| Resolve + scan + AI | `-rt lib==ver --scan -gpt` |
| Scan + PNG diagram | `-sl lib==ver -d` |
| Scan + HTML diagram | `-sl lib==ver -dv` |
| License check | `--check-licenses-pk lib` |
| License from file | `--check-licenses-file file.txt` |
| AI analysis | `-sl lib==ver -gpt` |


---

## Web API Examples

### Scan packages via API

```bash
curl -X POST http://localhost:8080/api/v1/scans \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"packages": ["flask==2.2.5", "django==4.2"]}'
```

### Scan requirements via API

```bash
curl -X POST http://localhost:8080/api/v1/scans \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"requirements": "flask==2.2.5\nrequests==2.31.0\ndjango==4.2"}'
```

### Scan Lambda Layer via API

```bash
curl -X POST http://localhost:8080/api/v1/scans/lambda-layer \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -F "file=@my-lambda-layer.zip"
```

### Push pre-computed results from CLI

```bash
curl -X POST http://localhost:8080/api/v1/scans/push \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "packages_input": "flask==2.2.5",
    "results": [
      {
        "package_name": "flask",
        "package_version": "2.2.5",
        "source": "osv",
        "vuln_id": "GHSA-example",
        "severity": "high",
        "cvss_score": 7.5,
        "summary": "Example vulnerability"
      }
    ]
  }'
```

### List scans

```bash
curl http://localhost:8080/api/v1/scans?page=1&per_page=10 \
  -H "Authorization: Bearer YOUR_TOKEN"
```

### Get scan detail

```bash
curl http://localhost:8080/api/v1/scans/15 \
  -H "Authorization: Bearer YOUR_TOKEN"
```

### Download report

```bash
# Available formats: json, html, pdf, sarif, junit
curl -o report.pdf http://localhost:8080/api/v1/scans/15/report/pdf \
  -H "Authorization: Bearer YOUR_TOKEN"
```

### Get package dependencies

```bash
curl http://localhost:8080/scans/dependencies/flask?version=3.0.0 \
  -H "Accept: application/json"
```

### Health check (no auth)

```bash
curl http://localhost:8080/api/v1/health
```

# CLI Command Examples

All commands are executed from the project root as `python cli/main.py [options]`.

---

## Scanning Libraries

### Scan a single library

```bash
python cli/main.py -sl flask==2.0.0
```

Queries OSV, NVD, and Snyk and displays findings and source coverage. NVD
matches are candidates whose applicability is unverified, and Snyk public
HTML coverage is unverified; these sources make the scan partial. Results can
be cached. A response without findings does not prove a package is safe.

Dependencies: None. Standalone command.

---

### Scan multiple libraries

```bash
python cli/main.py -sl flask==2.0.0 django==3.2.0 requests==2.25.0
```

Scans multiple libraries against OSV, NVD, and Snyk. The input format is
`name==version`. Check each source's coverage before interpreting an empty
result; incomplete scans exit nonzero.

Dependencies: None. Standalone command.

---

### Scan from requirements.txt

```bash
python cli/main.py -sr requirements.txt
```

Reads a requirements.txt file and scans exact `name==version` entries with OSV.
Empty lines and comments are ignored. Unsupported lines, duplicate packages and
empty inputs reject the entire file before scanning, with line numbers. Source
failures result in a nonzero exit status rather than a clean result.

Dependencies: Requires a `requirements.txt` file with pinned versions (format `name==version`).

---

## Dependency Analysis

### Show declared dependencies

```bash
python cli/main.py -dt flask==2.0.0 --allow-unsafe-build
```

Uses pip's configured sources to obtain the exact artifact's metadata without
installing it, then lists declared dependency names. These may include optional
or conditional entries; versions and sub-dependencies are not resolved. A
temporary virtual environment is removed afterward. The explicit
`--allow-unsafe-build` flag is required because preparing metadata may execute
package code. Use only trusted packages in an isolated environment.

Dependencies: Requires internet connection to PyPI to download the package.

---

### Show declared dependencies of multiple libraries

```bash
python cli/main.py -dt flask==2.0.0 django==3.2.0 --allow-unsafe-build
```

Same as above but for multiple libraries. Shows the declared dependencies of each one sequentially. Useful for comparing what dependencies different packages share. Does not resolve versions; only shows what each package declares in its metadata.

Dependencies: Requires internet connection to PyPI.

---

### Resolve full dependency tree

```bash
python cli/main.py -rt flask==2.0.0 --allow-unsafe-build
```

Creates a temporary virtualenv and uses pip's dry-run report to list resolved
versions, including transitive dependencies, for the current pip environment.
The output is a flat list, not a graph or lockfile. Both virtualenv creation and
resolution have 300-second timeouts.

To retain the requested/effective versions and sanitized artifact origins:

```bash
python cli/main.py -rt flask==3.0.0 --dependency-report dependencies.json --allow-unsafe-build
```

The report contains package names and source hosts, so protect it as needed.
It omits source URL credentials, paths and query strings. Each resolved
artifact also lists names from its declared requirements; these can include
inactive conditions and extras, and do not prove dependency edges.

Dependencies: Requires internet connection to PyPI. Uses `pip` internally.

---

### Resolve tree + scan vulnerabilities

```bash
python cli/main.py -rt flask==2.0.0 django==3.2.0 --scan --allow-unsafe-build
```

Resolves dependencies for the specified libraries and scans the resulting
packages with OSV. This can include transitive dependencies but does not
guarantee complete resolution or vulnerability coverage.

Dependencies: Requires internet for PyPI and vulnerability databases. Combines `--scan` flag with `-rt`.

---

### Resolve tree + scan + export all formats

```bash
python cli/main.py -rt flask==2.0.0 --scan -oa --allow-unsafe-build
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
python cli/main.py -sl flask==2.0.0 -d --allow-unsafe-build
```

Scans the library, extracts its declared dependencies, and generates a PNG diagram using Graphviz. The diagram shows the root package connected to its direct dependencies as a directed graph. Saved in `reports/`. Requires Graphviz to be installed on the system (`brew install graphviz` on macOS or `apt install graphviz` on Linux).

Dependencies: Requires `-sl` to specify libraries. Requires Graphviz installed on the system.

---

### Generate dependency diagram for declared tree

```bash
python cli/main.py -dt flask==2.0.0 -d --allow-unsafe-build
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

### Analyze with an API key from the environment

```bash
python cli/main.py -sl flask==2.0.0 -gpt
```

Scans the library and sends results to OpenAI for analysis. Set
`OPENAI_API_KEY` through a secure environment mechanism. This sends package
and vulnerability data externally and can incur charges.

Dependencies: Requires `-sl` or `-sr` for data and `OPENAI_API_KEY`. Avoid
the supported `--gpt-token` argument: command arguments can expose credentials.

---

### Resolve tree + scan + AI analysis

```bash
python cli/main.py -rt flask==2.0.0 --scan -gpt --allow-unsafe-build
```

Resolves dependencies, scans the resulting packages and sends the results to
ChatGPT for analysis. The output depends on resolution and source coverage and
should be reviewed rather than treated as a complete risk assessment.

Dependencies: Combines `-rt`, `--scan`, and `-gpt`. Requires internet and `OPENAI_API_KEY`. Output is not a complete risk assessment.

---

## Version comparison and CI

```bash
python cli/main.py --compare-versions django==3.2 --target-versions 4.2 5.0
python cli/main.py --compare-versions django==3.2 --recommend-versions
python cli/main.py -sr requirements.txt --junit-xml report.xml --sarif report.sarif --fail-on high
```

Comparison queries OSV and, for recommendations, PyPI; incomplete coverage exits
with code 2. Add `--portal https://your-portal` to compare through the API with
`VULNTHREE_API_TOKEN` supplied via the environment. Scan exit codes are 0 for
success, 1 for the selected severity policy and 2 for incomplete coverage or
handled errors. `--push URL` uploads scan results and coverage to the portal;
use HTTPS outside local development.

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
python cli/main.py -rt flask==2.0.0 django==3.2.0 --scan -oa --allow-unsafe-build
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
| Dependency tree | `-dt lib==ver --allow-unsafe-build` |
| Resolve tree | `-rt lib==ver --allow-unsafe-build` |
| Resolve + scan | `-rt lib==ver --scan --allow-unsafe-build` |
| Resolve + scan + reports | `-rt lib==ver --scan -oa --allow-unsafe-build` |
| Resolve + scan + AI | `-rt lib==ver --scan -gpt --allow-unsafe-build` |
| Scan + PNG diagram | `-sl lib==ver -d` |
| Scan + HTML diagram | `-sl lib==ver -dv` |
| License check | `--check-licenses-pk lib` |
| License from file | `--check-licenses-file file.txt` |
| AI analysis | `-sl lib==ver -gpt` |


---

## Web API Examples

The HTTP addresses below are for local development only. Use HTTPS in
production and supply an appropriately scoped API token securely. Do not copy
real tokens into shell history or published logs. See [API documentation](API_DOCS.md).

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

This minimal request omits source coverage, so its status is unverified.
The CLI `--push` option sends its recorded coverage with the results.

### List scans

```bash
curl 'http://localhost:8080/api/v1/scans?page=1&per_page=10' \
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
curl -X POST 'http://localhost:8080/scans/dependencies/flask?version=3.0.0&scan_id=15' \
  --cookie cookies.txt \
  -H "X-CSRFToken: $CSRF_TOKEN" \
  -H "Accept: application/json"
```

This portal route requires an authenticated browser session; it does not use a
Bearer API token. Protect `cookies.txt` as a credential and obtain the CSRF
token from the same session. Project write access and an exact version are
required. The JSON reports PyPI release metadata with `artifact: null`: no
artifact is resolved or executed. Dependency names are declarations, not
resolved version pins, and release metadata may differ between artifacts.

### Health check (no auth)

```bash
curl http://localhost:8080/api/v1/health
```

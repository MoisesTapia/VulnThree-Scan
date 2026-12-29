![VulnThree-Scan Logo](web/static/images/vulnthree_main.png)

# 🔍 vulnthree

`vulnthree` is a CLI tool written in Python to scan security vulnerabilities in Python libraries and their dependencies using multiple vulnerability databases (OSV.dev, NVD, and Snyk). It supports multiple report formats including JSON, SPDX, CycloneDX and SWID. It also includes a web interface with user authentication.

## 🚀 Installation

### Local Installation

For the complete web installation, use Python 3.11 (the Docker-tested version):

```bash
git clone https://github.com/MoisesTapia/VulnThree-Scan.git
cd VulnThree-Scan
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Docker

```bash
# CLI
docker build -t vulnthree-scan .

# Web interface
docker build -f Dockerfile.web -t vulnthree-scan-web .
```

## ⚡ Quick Start

```bash
# Activate virtualenv
source .venv/bin/activate

# Scan a library
python cli/main.py -sl flask==2.0.0

# Scan from requirements.txt
python cli/main.py -sr requirements.txt

# Compare versions locally, or use --portal to call the web API
python cli/main.py --compare-versions django==3.2 --target-versions 4.2 5.0
python cli/main.py --compare-versions django==3.2 --recommend-versions

# Show help
python cli/main.py -h
```

Scans require exact versions (`name==version`). Requirements files accept
comments and exact pins; ranges, markers, extras, URLs, pip options, duplicate
packages and empty inputs are rejected before scanning. `-sr` and resolved
dependency scans query OSV; `-sl` queries OSV, NVD and Snyk. A failed source
marks the scan incomplete and the CLI exits nonzero; a successful response
only describes the sources queried, not a guarantee of complete vulnerability
coverage. Historical web scans without source coverage are shown as unverified.
NVD results are candidates whose applicability to the requested version is not
verified, and Snyk's public HTML integration cannot verify completeness. Scans
using either are therefore partial until those integrations are improved.

The CLI distribution targets Python 3.8+. Clean Docker installations and 28
focused CLI/comparison tests passed on Python 3.8 through 3.15; this is not a
full-suite certification. The web application is tested separately on Python
3.11. Run the focused matrix with `sh scripts/test-python-matrix.sh` (Docker
and access to PyPI are required). CI can use `--fail-on all|low|medium|high|critical`
to exit with code 1 when findings meet the policy; the default `none` preserves
the previous behavior. Unknown severities trigger `all` only. Incomplete scans
or handled execution errors exit with code 2, regardless of the findings policy.

`--junit-xml report.xml` writes one failed test per finding and a source-coverage
test that errors when the scan is incomplete or unverified. Names include the
package version and source, with suffixes for duplicates. Invalid XML characters
are replaced with U+FFFD. Suite timestamps indicate report generation time;
hostname `not-recorded` and durations of zero are placeholders, not measurements.
The XML was validated against the public Apache Ant JUnit schema. GitLab CI can
publish it with `artifacts:reports:junit`, and GitHub Actions can upload it as
an artifact; AWS CodeBuild supports `JUNITXML` reports. These hosted consumers
have not been tested here. Respect GitLab's report size and test-case limits.

Web and API report downloads are generated on demand in private temporary
files and removed when the response closes; only metadata is retained in the
database, until the associated scan is deleted. This does not clean up files
created by older versions.

Before committing, scan staged changes locally with
`sh scripts/check-staged-secrets.sh` (requires Gitleaks). This is a preventive
check, not proof that the repository or its history contains no secrets.

Comparison prints JSON, exits with code 2 when coverage is incomplete, and
queries OSV (and PyPI when recommending versions). For portal-side comparison,
set `VULNTHREE_API_TOKEN` to an analyst/admin write token and add
`--portal https://your-portal`; HTTP is allowed only for localhost. The portal
executes the comparison but does not store it as a scan.

## 🔐 API Keys (Optional)

Create a `.env` file in the project root:

```bash
NVD_API_KEY=your_nvd_api_key_here
SNYK_API_KEY=your_snyk_api_key_here
OPENAI_API_KEY=your_openai_api_key_here
```

- OSV.dev works without API key (default, always active)
- NVD works without a key; local requests are limited to one every 6.1 seconds.
- Snyk's public HTML results are unverified; its documented v1 pip API requires a token.

The optional AWS Inspector worker imports active findings and coverage from one
account and region every 24 hours. It requires a read-only IAM identity and
explicit activation; see [Docker setup](docs/docker.md#aws-inspector-opcional).

## 🧪 CLI Command Reference

All commands are executed as `python cli/main.py [options]`.

### Scanning

| Flag | Description |
|------|-------------|
| `-sl`, `--scan-lib` | Scan one or more libraries (format: `name==version`) |
| `-sr`, `--scan-req` | Scan a requirements.txt file |
| `--scan` | Scan vulnerabilities in resolved dependencies (use with `-rt`) |

### Dependency Analysis

| Flag | Description |
|------|-------------|
| `-dt`, `--dependency-tree` | Show declared dependencies of libraries |
| `-rt`, `--resolved-tree` | Resolve and show final pinned dependencies |

### Visualization

| Flag | Description |
|------|-------------|
| `-d`, `--diagram-three` | Generate PNG dependency diagram (requires graphviz) |
| `-dv`, `--diagram-vuln-three` | Generate interactive HTML diagram with vulnerabilities |

### Report Formats

| Flag | Description |
|------|-------------|
| `-o`, `--output` | Generate JSON report |
| `-cdx`, `--cyclonedx` | Generate CycloneDX report |
| `-spdx`, `--spdx` | Generate SPDX report |
| `-swid`, `--swid` | Generate SWID XML report |
| `-oa`, `--output-all` | Generate all formats at once |

### License Analysis

| Flag | Description |
|------|-------------|
| `--check-licenses` | Analyze licenses of installed packages |
| `--check-licenses-file FILE` | Analyze licenses from a requirements file |
| `--check-licenses-pk PKG [PKG ...]` | Analyze licenses fetching directly from PyPI |

### AI Analysis

| Flag | Description |
|------|-------------|
| `-gpt`, `--check-gpt` | Analyze results with ChatGPT |
| `-token`, `--gpt-token` | Provide OpenAI API token (or use `.env`) |

## 📋 Usage Examples

See [docs/examples.md](docs/examples.md) for a complete list of command combinations.

### Basic scan
```bash
python cli/main.py -sl flask==2.0.0 django==3.2.0
```

### Scan + all report formats
```bash
python cli/main.py -sl flask==2.0.0 requests==2.25.0 -oa
```

### Resolve dependency tree + scan vulnerabilities
```bash
python cli/main.py -rt flask==2.0.0 django==3.2.0 --scan
```

### Resolve tree + scan + export all formats
```bash
python cli/main.py -rt flask==2.0.0 --scan -oa
```

### Generate interactive vulnerability diagram
```bash
python cli/main.py -sl flask==2.0.0 django==3.2.0 -dv
```

### Generate dependency diagram (PNG)
```bash
python cli/main.py -sl flask==2.0.0 -d
```

### Check licenses from PyPI
```bash
python cli/main.py --check-licenses-pk flask==2.0.0 requests
```

### Scan from requirements + vulnerability diagram
```bash
python cli/main.py -sr requirements.txt -dv
```

### AI analysis with ChatGPT
```bash
python cli/main.py -sl flask==2.0.0 -gpt
```

## 🌐 Web Interface

Start the current portal with Docker Compose as described in
[docs/web-interface.md](docs/web-interface.md). Configure unique initial admin
credentials before the first start. The legacy `web/app.py` is disabled.

Features:
- User authentication (register/login)
- Package scanning with multi-database results
- Requirements.txt scanning
- Responsive web UI

See [docs/web-interface.md](docs/web-interface.md) for details.

## 🐳 Docker Usage

See [docs/docker.md](docs/docker.md) for Docker-specific instructions and examples.

## 📖 Documentation

| Document | Description |
|----------|-------------|
| [docs/examples.md](docs/examples.md) | All CLI command combinations |
| [docs/docker.md](docs/docker.md) | Docker usage and deployment |
| [docs/web-interface.md](docs/web-interface.md) | Web interface setup and API |
| [docs/vulnerability-databases.md](docs/vulnerability-databases.md) | Database integrations (OSV, NVD, Snyk) |

## ⚠️ Troubleshooting

- `ModuleNotFoundError: No module named 'core'` → Make sure you run from the project root: `python cli/main.py`
- `OpenAI quota exceeded` → Check [platform.openai.com/account/usage](https://platform.openai.com/account/usage)
- `Database not initialized` → Apply migrations with `flask --app 'web:create_app()' db upgrade`
- Graphviz not found for `-d` → Install with `brew install graphviz` (macOS) or `apt install graphviz` (Linux)

## 👨‍💻 Author

Created by `cl0wnr3v` 🐍✨

---
Contributions and PRs are welcome!

![VulnThree-Scan Logo](web/static/images/vulnthree_main.png)

# 🔍 vulnthree

`vulnthree` scans Python and PHP Composer dependencies for known vulnerabilities. Python scans support OSV.dev, NVD and Snyk depending on the scan mode; Composer scans query OSV Packagist. It supports JSON, SPDX, CycloneDX and SWID reports and a web interface with user authentication.

For the proposed, not yet deployed WAF integration, see the
[BunkerWeb evaluation](docs/bunkerweb.md).
Project-scoped CycloneDX and SPDX import is documented in the
[web interface guide](docs/web-interface.md#inventarios-sbom-por-proyecto).

## Product roadmap

Ecosystem support is cumulative; future entries are a roadmap, not a release commitment:

| Version | Ecosystem | Intended package managers |
|---|---|---|
| 1.0.0 | Python | pip / PyPI |
| 1.1.0 (planned) | PHP | Composer |
| 3.0.0 | JavaScript / TypeScript | npm, Yarn, pnpm, Bun |
| 4.0.0 | Java / JVM | Maven, Gradle |
| 5.0.0 | .NET | NuGet |

Version 1.0 supports pinned Python requirements and Python components in the
documented CycloneDX and SPDX formats. Work in progress for 1.1 adds Composer
lockfiles and Composer components. It does not natively parse every Python
lockfile or analyze other ecosystems. Poetry, uv, Go Modules,
Cargo, RubyGems/Bundler, Swift Package Manager, CocoaPods, Pub, Conan and
vcpkg are candidates for later evaluation, with no scheduled release.
Release notes are in [CHANGELOG.md](CHANGELOG.md).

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

# Scan a Composer lockfile, including production and development packages
python cli/main.py --composer-lock composer.lock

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

Composer scanning requires `composer.lock`, never runs Composer or its plugins,
and does not accept `composer.json` alone. Inputs are limited to 2 MiB and 500
packages. Production and development scopes are preserved; SBOMs without
scope information use `unknown`. Branch or unsupported versions are skipped
and make coverage incomplete. OSV receives package names and versions: a
Packagist lookup does not prove that a private or alternate repository's
package is covered or that no vulnerabilities exist. Repository URLs and other
lockfile metadata are not retained in the web scan snapshot. Python-only
dependency resolution and version comparisons do not support Composer.

The CLI distribution targets Python 3.8+. On each Docker image from Python
3.8 through 3.15, 75 focused CLI/core tests passed and an installed wheel
successfully produced JUnit and SARIF reports for a simulated scan; this is
not a full-suite certification. The web application is tested separately on
Python 3.11. Run the focused matrix with `sh scripts/test-python-matrix.sh`
(Docker and access to PyPI are required). CI can use `--fail-on all|low|medium|high|critical`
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
check, not proof that the repository or its history contains no secrets. The
prepared CI workflow scans introduced commits without publishing tool output;
it has no effect until Actions and required branch checks are enabled.

### Tests

Run the default suite with no external network access:

```bash
docker build -f Dockerfile.web -t vulnthree-test .
docker run --rm --network none --entrypoint /app/venv/bin/python \
  -v "$PWD:/workspace:ro" -w /workspace vulnthree-test \
  -m pytest -p no:cacheprovider --strict-markers
```

External tests are skipped by default. To run them intentionally, use
`python -m pytest --run-external -m external` in an appropriately configured
environment. Some contact providers, download packages or use local credentials;
others check local Redis or Docker Compose. Some legacy diagnostics have outdated
assumptions and are not release gates. The E2E tests use a local HTTP server and
simulated provider responses, and check both complete and failed coverage.

The prepared test workflow covers the offline portal suite, focused CLI matrix,
and Python correctness checks. Repository Actions remain disabled. Before
enabling them, review the existing release workflows and configure required
checks in branch protection; workflow definitions alone do not enforce them.

Comparison prints JSON, exits with code 2 when coverage is incomplete, and
queries OSV (and PyPI when recommending versions). For portal-side comparison,
set `VULNTHREE_API_TOKEN` to an analyst/admin write token and add
`--portal https://your-portal`; HTTP is allowed only for localhost. The portal
executes the comparison but does not store it as a scan.

## 🔐 API Keys (Optional)

Provide `NVD_API_KEY`, `SNYK_API_KEY` or `OPENAI_API_KEY` through your
environment's secret manager when needed. Do not commit credentials or put
them in command-line arguments. The CLI can also read a local `.env`, but its
contents may remain in shell backups or repository history; prefer secure
environment injection.

- OSV.dev works without API key (default, always active)
- NVD works without a key; local requests are limited to one every 6.1 seconds.
- Snyk's public HTML results are unverified; its documented v1 pip API requires a token.

The optional AWS Inspector worker imports active findings and coverage every
24 hours for configured AWS accounts with explicitly granted project resources.
It assumes a read-only IAM role for each account and requires explicit activation.

Portal users create projects and manage project-scoped API keys from **Projects**.
Set `VULNTHREE_API_TOKEN` to a project's write key and use
`python cli/main.py -sr requirements.txt --push https://your-portal` to import
results into that project. Both `--push` and `--portal` require HTTPS except
for localhost, and reject redirects; use the portal's final URL directly.
Members see only their projects; platform administrators
do not automatically see their scans. Legacy scans remain visible only to their
original owner in the web interface.

The project migration irreversibly deletes existing API keys. Back up the
database and arrange key replacement before upgrading. Existing `viewer` users
become workspace owners; legacy scans remain unassigned, and assigning them to
projects is not yet available. Downgrading does not recover deleted keys and
removes project associations.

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

Both commands require an exact `name==version`. They show the requested and
effective root version and the artifact's source origin; `-rt` also shows
the resolved packages' origins. A SHA-256 is shown only when pip reports one.
Credentials, paths and query strings are omitted from origins. These values
are not automatically retained as historical scan metadata. Use
`--dependency-report FILE` with either command to save a JSON record; protect
it because package names and source hosts can be sensitive. The file is
overwritten if it already exists. In a resolved report, each artifact includes
the names of its declared dependencies as reported by pip. These names can
include inactive conditions or extras and do not establish resolved edges.

Declared dependencies can include optional or environment-specific entries;
the resolved output is a flat list for the current pip environment, not a
graph of dependency edges or a lockfile. Resolution requires a virtual
environment with pip supporting `--dry-run --report`. Package builds may execute
untrusted code even during metadata preparation. The CLI refuses these
operations unless `--allow-unsafe-build` is explicitly supplied; use only
trusted sources in an isolated environment. This flag also applies to `-sl -d`.
The web portal instead reads PyPI release metadata without running pip.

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
| `--junit-xml FILE`, `--sarif FILE` | Generate CI reports at explicit paths |

### Version comparison and portal

| Flag | Description |
|------|-------------|
| `--compare-versions NAME==VERSION` | Compare an installed version |
| `--target-versions VERSION ...` | Analyze one to five explicit target versions |
| `--recommend-versions` | Analyze up to five recent stable releases from PyPI |
| `--portal URL` | Run the comparison through the portal API |
| `--push URL` | Upload scan results and coverage to the portal |
| `--api-token TOKEN` | Portal token; prefer `VULNTHREE_API_TOKEN` in the environment |
| `--fail-on LEVEL` | Fail CI on the configured severity threshold |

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
python cli/main.py -rt flask==2.0.0 django==3.2.0 --scan --allow-unsafe-build
```

### Resolve tree + scan + export all formats
```bash
python cli/main.py -rt flask==2.0.0 --scan -oa --allow-unsafe-build
```

### Generate interactive vulnerability diagram
```bash
python cli/main.py -sl flask==2.0.0 django==3.2.0 -dv
```

### Generate dependency diagram (PNG)
```bash
python cli/main.py -sl flask==2.0.0 -d --allow-unsafe-build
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

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for
copyright attribution.

---
Contributions and PRs are welcome!

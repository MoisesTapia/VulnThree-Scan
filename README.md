![VulnThree-Scan Logo](web/static/images/vulnthree_main.png)

# 🔍 vulnthree

`vulnthree` is a CLI tool written in Python to scan security vulnerabilities in Python libraries and their dependencies using multiple vulnerability databases (OSV.dev, NVD, and Snyk). It supports multiple report formats including JSON, SPDX, CycloneDX and SWID. It also includes a web interface with user authentication.

## 🚀 Installation

### Local Installation

Clone the repository and use Python 3.8+:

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

# Show help
python cli/main.py -h
```

## 🔐 API Keys (Optional)

Create a `.env` file in the project root:

```bash
NVD_API_KEY=your_nvd_api_key_here
SNYK_API_KEY=your_snyk_api_key_here
OPENAI_API_KEY=your_openai_api_key_here
```

- OSV.dev works without API key (default, always active)
- NVD works without key but with rate limiting (6s delay vs 0.6s with key)
- Snyk public database works without key; full API requires key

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

```bash
# Initialize user database
python web/init_db.py

# Start the web server
python web/app.py
```

Visit `http://localhost:5000`. Features:
- User authentication (register/login)
- Package scanning with multi-database results
- Requirements.txt scanning
- Responsive UI with Bootstrap 5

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
- `Database not initialized` → Run `python web/init_db.py`
- Graphviz not found for `-d` → Install with `brew install graphviz` (macOS) or `apt install graphviz` (Linux)

## 👨‍💻 Author

Created by `cl0wnr3v` 🐍✨

---
Contributions and PRs are welcome!

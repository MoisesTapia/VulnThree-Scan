![VulnThree-Scan Logo](web/static/images/VulnThreeScan.png)

# 🔍 vulnthree

`vulnthree` is a CLI tool written in Python to scan security vulnerabilities in Python libraries and their dependencies using multiple vulnerability databases (OSV.dev, NVD, and Snyk). It supports multiple report formats including JSON, SPDX, CycloneDX and SWID. Additionally, it now includes a web interface with user authentication for easier access to vulnerability scanning.

## 🚀 Installation

### Option 1: Local Installation

Clone the repository and make sure you are using Python 3.8+:

```bash
git clone https://github.com/MoisesTapia/VulnThree-Scan.git
cd VulnThree-Scan
pip install -r requirements.txt
```

### Web Interface Setup

To use the web interface, you'll need to initialize the database:

```bash
python web/init_db.py
```

This will create a `users.db` SQLite database file with the necessary tables for user authentication.

### Option 2: Using Docker

Build the Docker image:

```bash
docker build -t vulnthree-scan .
```

Or pull the latest version from GitHub Container Registry (if available):

```bash
docker pull ghcr.io/moisestapia/vulnthree-scan:latest
```

## 🐳 Using with Docker

### 🔒 Security Considerations

The Docker image follows security best practices:
- Runs as non-root user by default
- Uses a minimal distroless base image
- Implements strict file permissions
- No shell or unnecessary tools in the runtime environment

### Web Interface

The Docker image also includes the web interface with authentication. To access it, you need to expose port 5000:

```bash
docker run --rm -p 5000:5000 vulnthree-scan-web
```

Then visit `http://localhost:5000` in your browser to access the web interface.

### 🔄 Getting the Image

```bash
# Build CLI locally (from the project directory)
docker build -t vulnthree-scan .

# Build Web Interface locally (from the project directory)
docker build -f Dockerfile.web -t vulnthree-scan-web .

# Or pull the latest version from GitHub Container Registry (if available)
docker pull ghcr.io/moisestapia/vulnthree-scan:latest
```

### 📋 Basic Usage Examples

#### Scan a Single Library
```bash
docker run --rm \
  -v $(pwd)/reports:/app/reports \
  vulnthree-scan -sl flask==2.0.0
```

#### Scan a requirements.txt File
```bash
# Make sure requirements.txt is in the current directory
docker run --rm \
  -v $(pwd):/app \
  vulnthree-scan -sr requirements.txt
```

#### Specify Custom Output Directory
```bash
mkdir -p ./results
docker run --rm \
  -v $(pwd)/results:/app/reports \
  vulnthree-scan -sl django==3.2 -o json
```

#### Access Web Interface
```bash
docker run --rm -p 5000:5000 vulnthree-scan-web
```
Then visit `http://localhost:5000` in your browser.

### 🔑 Using Environment Variables

#### Configure API Keys
```bash
docker run --rm \
  -e NVD_API_KEY=your_nvd_key \
  -e SNYK_API_KEY=your_snyk_key \
  -v $(pwd)/reports:/app/reports \
  vulnthree-scan -sl requests==2.28.0
```

#### Use a .env File
```bash
echo "NVD_API_KEY=your_nvd_key" > .env
echo "SNYK_API_KEY=your_snyk_key" >> .env

docker run --rm \
  --env-file .env \
  -v $(pwd)/reports:/app/reports \
  vulnthree-scan -sl requests==2.28.0
```

### 🏷️ Available Tags

- `latest` - Latest stable version (default)
- `slim` - Smaller image with minimal dependencies
- `dev` - Development version with additional tools

### 🛠️ Advanced Usage

#### Generate Dependency Diagram
```bash
docker run --rm \
  -v $(pwd)/reports:/app/reports \
  vulnthree-scan -sl django==3.2 -d
```

#### Scan with Multiple Output Formats
```bash
docker run --rm \
  -v $(pwd)/reports:/app/reports \
  vulnthree-scan -sl flask==2.0.0 -o json -o html
```

#### Use a Corporate Proxy
```bash
docker run --rm \
  -e http_proxy=http://proxy.corp.com:8080 \
  -e https_proxy=http://proxy.corp.com:8080 \
  -v $(pwd)/reports:/app/reports \
  vulnthree-scan -sl requests==2.28.0
```

### 🔍 Troubleshooting

#### Check Installed Version
```bash
docker run --rm vulnthree-scan --version
```

#### Check Dependencies
```bash
docker run --rm vulnthree-scan -dt django==3.2
```

#### Run in Debug Mode
```bash
docker run --rm -e DEBUG=1 vulnthree-scan -sl flask==2.0.0 -v
```

## 🧪 Complete Command Reference

### 🔍 Scanning Commands

| Command | Description | Example |
|---------|-------------|---------|
| `-sl SCAN_LIB`, `--scan-lib SCAN_LIB` | Scan one or more specific libraries using multiple vulnerability databases (OSV, NVD, Snyk) | `python3 vulnthree.py -sl flask==2.0 django==3.0` |
| `-sr SCAN_REQ`, `--scan-req SCAN_REQ` | Scan a requirements.txt file using multiple vulnerability databases (OSV, NVD, Snyk) | `python3 vulnthree.py -sr requirements.txt` |
| `--scan-resolved SCAN_RESOLVED` | Resolves dependencies and identifies vulnerabilities in each package using multiple vulnerability databases (OSV, NVD, Snyk) | `python3 vulnthree.py --scan-resolved flask==2.0` |

### 🔐 API Integration

VulnThree-Scan now integrates with multiple vulnerability databases:

1. **OSV.dev** (default) - Open Source Vulnerabilities database
2. **NVD** (National Vulnerability Database) - Requires API key in `.env` file
3. **Snyk** - Requires API key in `.env` file

To use NVD and Snyk integrations, add your API keys to the `.env` file:

```bash
NVD_API_KEY=your_nvd_api_key_here
SNYK_API_KEY=your_snyk_api_key_here
```

When API keys are provided, VulnThree-Scan will automatically query all three databases for comprehensive vulnerability coverage.

### 📚 Dependency Analysis Commands

| Command | Description | Example |
|---------|-------------|---------|
| `-dt DEPENDENCY_TREE`, `--dependency-tree DEPENDENCY_TREE` | Displays declared dependencies of multiple libraries | `python3 vulnthree.py -dt flask==2.0 urllib3==1.23` |
| `-rt RESOLVED_TREE`, `--resolved-tree RESOLVED_TREE` | Resolves and prints final dependencies of multiple libraries | `python3 vulnthree.py -rt flask==2.0 urllib3==1.23` |
| `--scan-after-resolve` | After --resolved-tree, scan all resolved dependencies for vulnerabilities | `python3 vulnthree.py -rt flask==2.0 --scan-after-resolve` |

### 📋 License Analysis Commands

| Command | Description | Example |
|---------|-------------|---------|
| `--check-licenses` | Analyalyze software licenses of dependencies for compliance | `python3 vulnthree.py --check-licenses -sl flask==2.0` |
| `--check-licenses-file CHECK_LICENSES_FILE` | Analyze software licenses from a requirements file | `python3 vulnthree.py --check-licenses-file requirements.txt` |
| `--check-licenses-pk CHECK_LICENSES_PK` | Analyze software licenses by fetching directly from PyPI (supports version specification) | `python3 vulnthree.py --check-licenses-pk flask==2.0.0` |

### 📊 Visualization Commands

| Command | Description | Example |
|---------|-------------|---------|
| `-d`, `--diagram-three` | Generate a diagram with library and dependencies using multiple vulnerability databases | `python3 vulnthree.py -sl flask==2.0 -d` |
| `-dv`, `--diagram-vuln-three` | Generate a diagram with library, dependencies and its vulnerabilities from multiple databases | `python3 vulnthree.py -sl flask==2.0 -dv` |

### 📄 Report Generation Commands

| Command | Description | Example |
|---------|-------------|---------|
| `-o`, `--output` | Enables report generation in JSON format with vulnerabilities from multiple databases | `python3 vulnthree.py -sl flask==2.0 -o` |
| `-cdx`, `--cyclonedx` | Generates report in CycloneDX format with vulnerabilities from multiple databases | `python3 vulnthree.py -sl flask==2.0 -cdx` |
| `-spdx`, `--spdx` | Generates report in SPDX format with vulnerabilities from multiple databases | `python3 vulnthree.py -sl flask==2.0 -spdx` |
| `-swid`, `--swid` | Generates report in SWID format with vulnerabilities from multiple databases | `python3 vulnthree.py -sl flask==2.0 -swid` |
| `-oa`, `--output-all` | Generates all output formats | `python3 vulnthree.py -sl flask==2.0 -oa` |

### 🤖 AI Analysis Commands

| Command | Description | Example |
|---------|-------------|---------|
| `-gpt`, `--check-gpt` | Analyze the results with ChatGPT | `python3 vulnthree.py -sl flask==2.0 --check-gpt` |
| `-token GPT_TOKEN`, `--gpt-token GPT_TOKEN` | OpenAI API Token | `python3 vulnthree.py -sl flask==2.0 --check-gpt --gpt-token <YOUR_API_KEY>` |

### 🆘 Help Command

| Command | Description | Example |
|---------|-------------|---------|
| `-h`, `--help` | Show help message and exit | `python3 vulnthree.py -h` |

## 📋 Usage Examples

### Basic library scanning
```bash
python3 vulnthree.py -sl flask==2.0 django==3.0
```

### Scan from requirements file
```bash
python3 vulnthree.py -sr requirements.txt
```

### Resolve dependencies and scan for vulnerabilities
```bash
python3 vulnthree.py -rt flask==2.0 urllib3==1.23 --scan-after-resolve
```

### Generate all report formats
```bash
python3 vulnthree.py -sl flask==2.0 -oa
```

### Generate vulnerability diagram
```bash
python3 vulnthree.py -sl flask==2.0 -dv
```

### Analyze vulnerabilities with ChatGPT
```bash
python3 vulnthree.py -sl flask==2.0 --check-gpt --gpt-token <YOUR_API_KEY>
```

### Check software licenses for compliance
```bash
python3 vulnthree.py --check-licenses -sl flask==2.0
```

### Check licenses from requirements file
```bash
python3 vulnthree.py --check-licenses-file requirements.txt
```

### Check licenses directly from PyPI
```bash
# Check latest version
python3 vulnthree.py --check-licenses-pk flask

# Check specific version
python3 vulnthree.py --check-licenses-pk flask==2.0.0
```

### Use environment variable for API token
Create a `.env` file with:
```
OPENAI_API_KEY=your_openai_token
```

Then run:
```bash
python3 vulnthree.py -sl flask==2.0 --check-gpt
```

## 🌐 Web Interface

VulnThree-Scan now includes a comprehensive web interface with user authentication for easier access to vulnerability scanning and license analysis.

### Starting the Web Server

To start the web interface locally:

```bash
python web/app.py
```

Then visit `http://localhost:5000` in your browser.

### User Authentication

The web interface requires user authentication:

1. **Register**: Create a new account at `http://localhost:5000/register`
2. **Login**: Sign in at `http://localhost:5000/login`
3. **Scan**: After logging in, you can scan packages or requirements.txt files
4. **Logout**: End your session at any time using the logout button

### Web Interface Features

- **User Authentication**: Secure login and registration system with password hashing
- **Package Scanning**: Scan individual packages with optional version specification
- **Requirements.txt Scanning**: Scan all dependencies from a requirements.txt file
- **License Analysis**: Analyze software licenses of dependencies for compliance (CLI parity feature coming soon to web interface)
- **Results Display**: Clear visualization of vulnerabilities with severity levels
- **Multiple Database Integration**: Results from OSV, NVD, and Snyk (when configured)
- **Responsive Design**: Works on desktop and mobile devices
- **Modern UI**: Professional interface with Bootstrap 5 and custom styling
- **Visual Branding**: Project logo displayed prominently in the interface

### Web API Endpoints

- `GET /` - Home page (requires authentication)
- `GET /login` - Login page
- `POST /login` - Authenticate user
- `GET /register` - Registration page
- `POST /register` - Create new user
- `GET /logout` - Logout user
- `POST /api/scan` - Scan a single package
- `POST /api/scan-requirements` - Scan from requirements.txt content

## ⚠️ Common errors

- **Quota exceeded**:
  ```
  ⚠️ Your OpenAI quota is exceeded or inactive. Check: https://platform.openai.com/account/usage
  ```

- **Rate limit exceeded**:
  ```
  ⚠️ Rate limit reached. Try again later or upgrade your plan.
  ```

> Visit [platform.openai.com/account/usage](https://platform.openai.com/account/usage) to check your API usage or billing limits.

### Web Interface Issues

- **Database not initialized**: Run `python web/init_db.py` to create the user database
- **Port already in use**: Change the port in `web/app.py` or stop the process using port 5000
- **Authentication errors**: Clear browser cookies and try logging in again

## 👨‍💻 Author

Created by `cl0wnr3v` 🐍✨

---
Contributions and PRs are welcome!

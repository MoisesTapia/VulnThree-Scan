# Requirements Document - Auditoría de Proyecto vulnthree

## Introduction

Este documento presenta los hallazgos de una auditoría completa del proyecto vulnthree, un escáner CLI de vulnerabilidades para paquetes Python. La auditoría cubre tres áreas: bugs, malas prácticas de programación y vulnerabilidades de seguridad. Cada hallazgo se traduce en un requerimiento de corrección.

## Glossary

- **vulnthree**: Herramienta CLI para escanear vulnerabilidades en paquetes Python usando múltiples bases de datos (OSV, NVD, Snyk).
- **CLI**: Command Line Interface, la interfaz de línea de comandos principal del proyecto.
- **Scanner**: Módulo que consulta APIs externas de vulnerabilidades.
- **Sanitize**: Proceso de limpiar y validar entradas del usuario para prevenir inyecciones.
- **Cache**: Almacenamiento temporal en memoria de resultados de consultas previas.

---

## Área 1: Bugs

### Requirement 1 - Código muerto en CLI (scan_lib duplicado)

**User Story:** As a developer, I want the CLI to handle `--scan-lib` only once, so that there are no unreachable code paths.

#### Acceptance Criteria

1. WHEN the user provides the `--scan-lib` flag, THE CLI SHALL process the libraries exactly once using the multi-database scanner.
2. THE CLI SHALL NOT contain duplicate conditional blocks for the same argument flag.

**Hallazgo:** En `cli/main.py`, hay dos bloques `if args.scan_lib:` (líneas ~130 y ~160). El segundo bloque es código muerto porque el primero ejecuta `return`.

---

### Requirement 2 - sanitize_input rechaza paquetes válidos

**User Story:** As a user, I want to scan packages with valid names containing special characters, so that packages like `zope.interface` or names with hyphens work correctly.

#### Acceptance Criteria

1. WHEN the user provides a package name containing dots or hyphens, THE Scanner SHALL accept the input as valid.
2. IF the input contains shell injection characters (`;`, `|`, `&`, backticks), THEN THE Scanner SHALL reject the input.
3. THE Scanner SHALL validate package names against PyPI naming conventions (PEP 508).

**Hallazgo:** `sanitize_input` en `core/scanner.py` y `core/utils.py` usa un regex `^[a-zA-Z0-9_.-]+$` pero primero elimina caracteres como `.` y `-` de la lista `dangerous_chars`, haciendo la validación inconsistente. Además, el carácter `$` (presente en la regex) aparece truncado en el código.

---

### Requirement 3 - SimpleCache no tiene TTL (Time-To-Live)

**User Story:** As a user, I want vulnerability scan results to be refreshed periodically, so that I always get up-to-date information.

#### Acceptance Criteria

1. THE Cache SHALL expire entries after a configurable time period (default: 1 hour).
2. WHEN a cached entry has expired, THE Scanner SHALL perform a fresh query to the API.

**Hallazgo:** `SimpleCache` en `core/scanner.py` no tiene mecanismo de expiración. Los resultados en caché (incluyendo errores) persisten indefinidamente durante la ejecución.

---

### Requirement 4 - scan_from_requirements fuerza extensión .txt incorrectamente

**User Story:** As a user, I want to scan any valid requirements file regardless of its extension, so that files like `requirements-dev.txt` or custom names work.

#### Acceptance Criteria

1. WHEN the user provides a file path, THE Scanner SHALL verify the file exists before modifying its name.
2. THE Scanner SHALL NOT forcefully append `.txt` to filenames that already have a valid extension.

**Hallazgo:** En `core/scanner.py`, `scan_from_requirements` llama a `sanitize_input` en el path del archivo (eliminando `/` y `.` en algunos casos) y luego fuerza la extensión `.txt`, lo cual puede romper paths válidos.

---

### Requirement 5 - mostrar_tabla_resultados usa emoji incorrecto

**User Story:** As a developer, I want test assertions to pass correctly, so that the test suite validates the actual output format.

#### Acceptance Criteria

1. THE utils module SHALL use a consistent prefix format for library names in the output table.
2. WHEN displaying library results, THE utils module SHALL use the format matching the test expectations.

**Hallazgo:** En `core/utils.py`, `mostrar_tabla_resultados` imprime `" Librería: {lib}=="` (sin emoji visible en el código), pero el test `test_core.py` espera `"📘 Librería: flask==2.0.0"`. Hay un desajuste entre la implementación y los tests.

---

### Requirement 6 - Errores silenciosos con bare except

**User Story:** As a developer, I want all exceptions to be properly handled and logged, so that debugging issues is straightforward.

#### Acceptance Criteria

1. THE system SHALL NOT use bare `except:` clauses without logging the exception.
2. WHEN an exception occurs during version checking, THE impact_analyzer SHALL log the error details.

**Hallazgo:** En `core/impact_analyzer.py` línea 23, hay un `except: pass` que silencia cualquier error al verificar la versión instalada.

---

## Área 2: Malas Prácticas de Programación

### Requirement 7 - Código duplicado en sanitize_input

**User Story:** As a developer, I want a single source of truth for input sanitization, so that maintenance is simplified.

#### Acceptance Criteria

1. THE system SHALL define the `sanitize_input` function in exactly one module.
2. THE system SHALL import the sanitize function from that single location in all modules that need it.

**Hallazgo:** `sanitize_input` está definida de forma casi idéntica en `core/scanner.py` y `core/utils.py`. También `sanitize_xml_input` en `core/formatter.py` duplica lógica similar.

---

### Requirement 8 - Función generate_consistent_filename duplicada

**User Story:** As a developer, I want utility functions defined in one place, so that changes only need to be made once.

#### Acceptance Criteria

1. THE system SHALL define `generate_consistent_filename` in exactly one module.
2. THE system SHALL import it where needed rather than re-defining it.

**Hallazgo:** `generate_consistent_filename` está definida tanto en `core/formatter.py` como en `core/diagram.py`.

---

### Requirement 9 - Falta de type hints en módulos principales

**User Story:** As a developer, I want type annotations in core modules, so that the code is self-documenting and IDE support improves.

#### Acceptance Criteria

1. THE Scanner module SHALL include type hints for all public function signatures.
2. THE vulnerability_scanner module SHALL include type hints for all public function signatures.

**Hallazgo:** Módulos como `core/scanner.py`, `core/vulnerability_scanner.py`, `core/impact_analyzer.py` carecen de type hints, mientras que `core/license_analyzer.py` sí los tiene (inconsistencia).

---

### Requirement 10 - Uso de subprocess sin timeout

**User Story:** As a user, I want CLI operations to have timeout limits, so that the tool does not hang indefinitely.

#### Acceptance Criteria

1. WHEN executing subprocess calls, THE system SHALL set a timeout of no more than 300 seconds.
2. IF a subprocess exceeds the timeout, THEN THE system SHALL raise a clear error message.

**Hallazgo:** Múltiples llamadas a `subprocess.run()` y `subprocess.check_output()` en `core/scanner.py` y `core/utils.py` no tienen el parámetro `timeout`, lo que puede causar que el programa se cuelgue indefinidamente.

---

### Requirement 11 - Archivos de test fuera de la carpeta test/

**User Story:** As a developer, I want all tests organized in the proper test directory, so that the project structure is clean.

#### Acceptance Criteria

1. THE project SHALL contain all test files within the `test/` directory.
2. THE project root SHALL NOT contain ad-hoc test scripts.

**Hallazgo:** Hay 6 archivos de test en la raíz del proyecto (`detailed_test.py`, `test_config_nvd_snyk.py`, `test_impact_analyzer.py`, `test_multi_db_scanner.py`, `test_notifier.py`, `test_nvd_snyk.py`, `test_pypi.py`) que no usan pytest y están fuera de la estructura de tests.

---

### Requirement 12 - Import tardío de datetime en notifier.py

**User Story:** As a developer, I want imports at the top of files following PEP 8, so that dependencies are visible at a glance.

#### Acceptance Criteria

1. THE notifier module SHALL import `datetime` at the top of the file.
2. THE system SHALL NOT use lazy imports inside methods unless there is a documented reason.

**Hallazgo:** En `core/notifier.py`, `_get_timestamp()` importa `datetime` dentro del método en lugar de al inicio del archivo.

---

### Requirement 13 - Ausencia de logging estructurado

**User Story:** As a developer, I want structured logging instead of print statements, so that output can be filtered and configured.

#### Acceptance Criteria

1. THE system SHALL use Python's `logging` module for all informational, warning, and error messages.
2. THE system SHALL allow configuring the log level via environment variable or CLI argument.

**Hallazgo:** Todo el proyecto usa `print()` para output informativo, de error y de debug, sin ningún framework de logging.

---

## Área 3: Vulnerabilidades de Seguridad

### Requirement 14 - Archivo .env versionado en el repositorio

**User Story:** As a security-conscious developer, I want secrets excluded from version control, so that API keys are not exposed.

#### Acceptance Criteria

1. THE `.gitignore` file SHALL include `.env` to prevent accidental commits of secrets.
2. THE repository SHALL NOT contain `.env` files with API key values.

**Hallazgo:** El archivo `.env` existe en el repositorio (aunque está vacío). Si un desarrollador coloca sus keys ahí y hace commit, quedarían expuestas. Debe verificarse que `.gitignore` lo excluye correctamente.

---

### Requirement 15 - Token de OpenAI parcialmente expuesto en logs

**User Story:** As a user, I want my API tokens to never appear in output, so that credentials remain confidential.

#### Acceptance Criteria

1. THE analyzer module SHALL NOT print any portion of the API token in logs or output.
2. WHEN confirming token usage, THE system SHALL only indicate whether a token is configured, without revealing characters.

**Hallazgo:** En `core/analyzer.py`, la función imprime `masked_token = token[:6] + "*"...` exponiendo los primeros 6 y últimos 2 caracteres del token. Esto es información suficiente para reducir el espacio de ataque.

---

### Requirement 16 - Inyección de comandos vía subprocess

**User Story:** As a security engineer, I want all subprocess calls to be safe from injection, so that malicious package names cannot execute arbitrary commands.

#### Acceptance Criteria

1. THE system SHALL pass subprocess arguments as a list (never as a shell string).
2. THE system SHALL NOT set `shell=True` in any subprocess call.
3. THE system SHALL validate package names against a strict allowlist pattern before passing them to subprocess.

**Hallazgo:** Aunque se usa la forma de lista en `subprocess.run()`, la función `sanitize_input` tiene problemas: el regex de validación contiene un carácter `$` que aparece corrupto en el código fuente, y no valida el formato estricto de nombres de paquetes PyPI antes de pasarlos a pip.

---

### Requirement 17 - Requests sin verificación de certificado SSL explícita

**User Story:** As a security engineer, I want all HTTP requests to verify SSL certificates, so that man-in-the-middle attacks are prevented.

#### Acceptance Criteria

1. THE system SHALL use `verify=True` (default) in all `requests.get()` and `requests.post()` calls.
2. THE system SHALL NOT disable SSL verification in any configuration.

**Hallazgo:** Aunque `requests` verifica SSL por defecto, no hay una política explícita ni test que lo confirme. En `core/cpe_mapper.py` no se usa timeout en las requests, lo cual también es un problema.

---

### Requirement 18 - Requests sin timeout en cpe_mapper.py

**User Story:** As a user, I want HTTP requests to have timeouts, so that the tool does not hang on unresponsive servers.

#### Acceptance Criteria

1. WHEN making HTTP requests, THE cpe_mapper module SHALL set a timeout of no more than 30 seconds.
2. IF a request times out, THEN THE system SHALL return an appropriate error message.

**Hallazgo:** En `core/cpe_mapper.py`, las funciones `map_package_to_cpe` y `search_cve_by_cpe` usan `requests.get()` sin parámetro `timeout`.

---

### Requirement 19 - Dockerfile con hash de imagen inválido

**User Story:** As a DevOps engineer, I want Docker builds to be reproducible and secure, so that supply chain attacks are mitigated.

#### Acceptance Criteria

1. THE Dockerfile SHALL reference valid image digests (SHA256 hashes) for base images.
2. THE Dockerfile SHALL use verified, real digests from official image registries.

**Hallazgo:** El Dockerfile usa digests inventados (`sha256:2e0f8f5c9a2c3c8c8e9c8c1f1f1f1f1f1...`) que no corresponden a imágenes reales. Esto causará que el build falle o que se use una imagen no verificada si se elimina la verificación.

---

### Requirement 20 - Dependencia nvdlib sin pin de seguridad

**User Story:** As a developer, I want all dependencies pinned to exact versions, so that supply chain attacks via dependency confusion are prevented.

#### Acceptance Criteria

1. THE `pyproject.toml` SHALL list `nvdlib` as a dependency with version constraints.
2. THE `requirements.txt` SHALL pin all dependencies to exact versions.

**Hallazgo:** `nvdlib` aparece en `requirements.txt` pero no en `pyproject.toml`, creando una discrepancia. Además, no tiene un rango de versión restrictivo en `pyproject.toml`.

---

### Requirement 21 - SMTP sin validación de certificado

**User Story:** As a security engineer, I want email notifications to use verified TLS connections, so that credentials are not sent over insecure channels.

#### Acceptance Criteria

1. WHEN connecting to an SMTP server, THE notifier module SHALL verify the server's TLS certificate.
2. THE notifier module SHALL use `smtplib.SMTP_SSL` or verify the certificate context after `starttls()`.

**Hallazgo:** En `core/notifier.py`, `send_email_notification` usa `server.starttls()` sin un contexto SSL que verifique certificados, lo cual es vulnerable a ataques MITM.

---

### Requirement 22 - Exposición de información sensible en reportes SWID

**User Story:** As a security engineer, I want generated reports to not expose internal details, so that vulnerability information is not leaked to unauthorized parties.

#### Acceptance Criteria

1. THE formatter SHALL sanitize all output fields to prevent information leakage.
2. WHEN generating SWID reports, THE formatter SHALL validate that CVE references use the expected URL format.

**Hallazgo:** En `core/formatter.py`, la función `to_swid` construye URLs con `f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve}"` donde `cve` podría contener contenido malicioso si no se sanitiza completamente antes de insertarse en el XML (aunque se aplica `sanitize_xml_input`, la función tiene problemas de truncamiento).

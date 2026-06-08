# Implementation Plan

- [x] 1. Corregir vulnerabilidades de seguridad críticas
- [x] 1.1 Eliminar exposición parcial de token en `core/analyzer.py`
  - Reemplazar la lógica de `masked_token` que imprime los primeros 6 y últimos 2 caracteres
  - Sustituir por un mensaje genérico: `"🔐 API token configured ✓"`
  - Aplicar en ambas funciones: `analyze_with_gpt` y `analyze_report_with_gpt`
  - _Requirements: 15_

- [x] 1.2 Agregar verificación de certificado TLS en `core/notifier.py`
  - Importar `ssl` al inicio del archivo
  - Crear `ssl.create_default_context()` y pasarlo a `server.starttls(context=context)`
  - Mover import de `datetime` al inicio del archivo (corrige Requirement 12 también)
  - _Requirements: 21, 12_

- [x] 1.3 Agregar timeouts a requests HTTP en `core/cpe_mapper.py`
  - Agregar `timeout=30` a ambas llamadas `requests.get()` en `map_package_to_cpe` y `search_cve_by_cpe`
  - _Requirements: 18_

- [x] 1.4 Corregir Dockerfile con imágenes válidas
  - Eliminar los digests SHA256 inventados de las directivas `FROM`
  - Usar `FROM python:3.11-slim AS builder` y `FROM gcr.io/distroless/python3-debian12` (sin hashes falsos)
  - Agregar comentario indicando que en producción se debe verificar el digest real
  - _Requirements: 19_

- [x] 1.5 Agregar `nvdlib` a `pyproject.toml` y verificar `.gitignore` incluye `.env`
  - Agregar `"nvdlib>=0.7.1,<1.0.0"` a la lista de dependencies en `pyproject.toml`
  - Verificar que `.gitignore` contiene la entrada `.env`
  - _Requirements: 20, 14_

- [ ]* 1.6 Write unit tests for security fixes
  - Test que verifica que el output de `analyze_with_gpt` no contiene caracteres del token
  - Test que verifica timeout en cpe_mapper
  - _Requirements: 15, 18_

- [x] 2. Corregir bugs funcionales
- [x] 2.1 Eliminar código muerto del segundo bloque `if args.scan_lib` en `cli/main.py`
  - Remover el segundo bloque `if args.scan_lib:` (aprox. líneas 160-175) que nunca se ejecuta
  - Verificar que el flujo del primer bloque cubre todos los casos (output, diagrama, etc.)
  - _Requirements: 1_

- [x] 2.2 Corregir `sanitize_input` y centralizar en `core/utils.py`
  - Reescribir `sanitize_input` en `core/utils.py` usando regex PEP 508 para nombres de paquetes
  - Agregar función `sanitize_file_path` que no destruya caracteres válidos de rutas
  - Agregar función `sanitize_package_name` y `sanitize_version` separadas
  - Eliminar la definición duplicada en `core/scanner.py`, importar desde `core/utils.py`
  - _Requirements: 2, 7, 16_

- [x] 2.3 Corregir `scan_from_requirements` para no forzar extensión `.txt`
  - Eliminar la lógica que fuerza `.txt` en la extensión
  - Usar `sanitize_file_path` en lugar de `sanitize_input` para el path
  - Verificar que el archivo existe tal como se proporciona
  - _Requirements: 4_

- [x] 2.4 Agregar TTL a `SimpleCache` en `core/scanner.py`
  - Modificar la clase `SimpleCache` para almacenar timestamp por entrada
  - Agregar parámetro `ttl_seconds` (default 3600)
  - En `get()`, verificar si la entrada ha expirado antes de retornarla
  - En `set()`, eliminar la entrada más antigua (no la primera) cuando el caché está lleno
  - _Requirements: 3_

- [x] 2.5 Corregir bare `except: pass` en `core/impact_analyzer.py`
  - Reemplazar `except: pass` por `except Exception as e:` con un print de warning
  - _Requirements: 6_

- [x] 2.6 Corregir formato de output en `core/utils.py` para alinear con tests
  - Verificar qué formato espera `test/unit/test_core.py` (emoji `📘`)
  - Ajustar `mostrar_tabla_resultados` para usar `📘 Librería:` o ajustar el test
  - _Requirements: 5_

- [ ]* 2.7 Write unit tests for bug fixes
  - Test para `sanitize_package_name` con nombres válidos e inválidos
  - Test para `SimpleCache` TTL expiration
  - _Requirements: 2, 3_

- [ ] 3. Corregir malas prácticas de programación
- [ ] 3.1 Eliminar duplicación de `generate_consistent_filename`
  - Mantener la función en `core/formatter.py`
  - En `core/diagram.py`, importar desde `core/formatter.py` y eliminar la definición local
  - _Requirements: 8_

- [ ] 3.2 Agregar timeouts a todas las llamadas `subprocess` en `core/scanner.py` y `core/utils.py`
  - Agregar `timeout=300` a todas las llamadas `subprocess.run()` y `subprocess.check_output()`
  - Agregar manejo de `subprocess.TimeoutExpired` con mensaje de error descriptivo
  - _Requirements: 10_

- [ ] 3.3 Mover archivos de test de la raíz a `test/integration/`
  - Mover `detailed_test.py` → `test/integration/test_detailed_scan.py`
  - Mover `test_config_nvd_snyk.py` → `test/integration/test_config_nvd_snyk.py`
  - Mover `test_impact_analyzer.py` → `test/integration/test_impact_analyzer.py`
  - Mover `test_multi_db_scanner.py` → `test/integration/test_multi_db_scanner.py`
  - Mover `test_notifier.py` → `test/integration/test_notifier.py`
  - Mover `test_nvd_snyk.py` → `test/integration/test_nvd_snyk.py`
  - Mover `test_pypi.py` → `test/integration/test_pypi.py`
  - Adaptar imports si es necesario (eliminar `sys.path` hacks)
  - _Requirements: 11_

- [ ] 3.4 Agregar type hints a funciones públicas de `core/scanner.py` y `core/vulnerability_scanner.py`
  - Agregar anotaciones de tipo (return type y parámetros) a las funciones públicas
  - Usar `Dict`, `List`, `Optional` de `typing`
  - _Requirements: 9_

- [ ]* 3.5 Write unit tests for refactored utilities
  - Test para verificar que `generate_consistent_filename` importado desde `formatter.py` funciona en `diagram.py`
  - _Requirements: 8_

# Design Document - Auditoría y Corrección del Proyecto vulnthree

## Overview

Este documento describe las soluciones de diseño para corregir los 22 hallazgos identificados en la auditoría del proyecto vulnthree. Las correcciones se organizan por prioridad: primero vulnerabilidades de seguridad, luego bugs, y finalmente malas prácticas.

## Architecture

La arquitectura actual del proyecto se mantiene. Los cambios son refactorizaciones internas sin alterar la interfaz pública del CLI.

```
vulnthree/
├── cli/main.py              # Punto de entrada CLI (corregir código muerto)
├── core/
│   ├── __init__.py
│   ├── analyzer.py          # Integración OpenAI (eliminar exposición de token)
│   ├── config.py            # Configuración centralizada (agregar timeout config)
│   ├── scanner.py           # Scanner principal (corregir sanitize, agregar timeouts)
│   ├── cpe_mapper.py        # Mapeo CPE (agregar timeouts)
│   ├── formatter.py         # Generación de reportes (corregir sanitización XML)
│   ├── diagram.py           # Diagramas (eliminar duplicación)
│   ├── impact_analyzer.py   # Análisis de impacto (corregir bare except)
│   ├── license_analyzer.py  # Análisis de licencias (sin cambios)
│   ├── multi_db_formatter.py # Formatter multi-DB (sin cambios)
│   ├── notifier.py          # Notificaciones (corregir TLS, imports)
│   ├── utils.py             # Utilidades (centralizar sanitize, eliminar duplicados)
│   └── vulnerability_scanner.py # Scanner multi-DB (agregar type hints)
├── test/                    # Tests (mover tests sueltos aquí)
└── Dockerfile               # (corregir hashes inválidos)
```

## Components and Interfaces

### 1. Módulo de sanitización centralizado (`core/utils.py`)

Se consolida toda la lógica de sanitización en `core/utils.py` y se elimina de los demás módulos.

```python
import re
from typing import Optional

# Patrón PEP 508 para nombres de paquetes válidos
PACKAGE_NAME_PATTERN = re.compile(r'^([A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?)$')

# Patrón para versiones válidas (PEP 440 simplificado)
VERSION_PATTERN = re.compile(r'^[0-9]+(\.[0-9]+)*([a-zA-Z0-9._-]*)$')

def sanitize_package_name(name: str) -> str:
    """Valida y sanitiza un nombre de paquete PyPI."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Package name must be a non-empty string")
    
    name = name.strip()[:128]
    
    if not PACKAGE_NAME_PATTERN.match(name):
        raise ValueError(f"Invalid package name: {name}")
    
    return name

def sanitize_version(version: str) -> str:
    """Valida y sanitiza una versión de paquete."""
    if not isinstance(version, str) or not version.strip():
        raise ValueError("Version must be a non-empty string")
    
    version = version.strip()[:64]
    
    if not VERSION_PATTERN.match(version):
        raise ValueError(f"Invalid version: {version}")
    
    return version

def sanitize_file_path(path: str) -> str:
    """Valida una ruta de archivo sin modificar caracteres válidos."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError("File path must be a non-empty string")
    
    # Prevenir traversal
    if '..' in path:
        raise ValueError("Path traversal detected")
    
    # No eliminar caracteres válidos de rutas como / y .
    dangerous_chars = [';', '&', '|', '`', '$', '(', ')', '{', '}', '<', '>']
    for char in dangerous_chars:
        if char in path:
            raise ValueError(f"Dangerous character '{char}' in path")
    
    return path.strip()[:500]
```

### 2. Cache con TTL (`core/scanner.py`)

```python
import time
from typing import Any, Optional

class SimpleCache:
    """Cache con TTL (Time-To-Live) para resultados de consultas."""
    
    def __init__(self, max_size: int = 100, ttl_seconds: int = 3600):
        self.cache: dict = {}
        self.max_size = max_size
        self.ttl_seconds = ttl_seconds
    
    def get(self, key: str) -> Optional[Any]:
        """Obtiene un valor del caché si existe y no ha expirado."""
        if key in self.cache:
            entry = self.cache[key]
            if time.time() - entry['timestamp'] < self.ttl_seconds:
                return entry['value']
            else:
                del self.cache[key]  # Expirado
        return None
    
    def set(self, key: str, value: Any) -> None:
        """Almacena un valor en el caché."""
        if len(self.cache) >= self.max_size:
            # Eliminar la entrada más antigua
            oldest_key = min(self.cache, key=lambda k: self.cache[k]['timestamp'])
            del self.cache[oldest_key]
        self.cache[key] = {'value': value, 'timestamp': time.time()}
```

### 3. Configuración de timeouts (`core/config.py`)

```python
class Config:
    def __init__(self):
        # ... existente ...
        self.http_timeout = int(os.getenv('HTTP_TIMEOUT', '30'))
        self.subprocess_timeout = int(os.getenv('SUBPROCESS_TIMEOUT', '300'))
        self.cache_ttl = int(os.getenv('CACHE_TTL', '3600'))
```

### 4. Corrección del CLI (`cli/main.py`)

Eliminar el segundo bloque `if args.scan_lib:` que es código muerto. El flujo correcto es:

```
scan_lib → scan_multiple_libraries() → mostrar_resultados_detallados()
```

### 5. Corrección de seguridad en analyzer.py

```python
def analyze_with_gpt(results, token):
    if not token or not isinstance(token, str):
        print("❌ Invalid API token provided.")
        return
    
    # NO imprimir ninguna porción del token
    print("🔐 API token configured ✓")
    
    client = OpenAI(api_key=token)
    # ...
```

### 6. Corrección SMTP en notifier.py

```python
import ssl

def send_email_notification(self, subject, body, recipient=None):
    # ...
    try:
        context = ssl.create_default_context()
        server = smtplib.SMTP(smtp_server, smtp_port)
        server.starttls(context=context)  # Verificación de certificado
        server.login(smtp_user, smtp_password)
        server.send_message(msg)
        server.quit()
        # ...
```

### 7. Corrección del Dockerfile

Eliminar los hashes inventados y usar tags verificables o digests reales:

```dockerfile
FROM python:3.11-slim AS builder
# Sin hash inválido - usar tag con pin de versión
# En producción, obtener el digest real con: docker pull python:3.11-slim && docker inspect --format='{{index .RepoDigests 0}}' python:3.11-slim

FROM gcr.io/distroless/python3-debian12 AS runtime
```

### 8. Corrección de scan_from_requirements

No aplicar `sanitize_input` al file path (que elimina caracteres válidos como `/` y `.`), y no forzar extensión `.txt`:

```python
def scan_from_requirements(file_path: str) -> dict:
    # Validar path sin destruir caracteres válidos
    file_path = sanitize_file_path(file_path)
    
    # NO forzar extensión .txt
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"❌ El archivo '{file_path}' no existe.")
    # ...
```

## Data Models

No se requieren cambios en los modelos de datos. Las estructuras de diccionarios existentes para resultados de vulnerabilidades se mantienen.

## Error Handling

### Estrategia de manejo de errores

1. **Reemplazar `except: pass`** en `impact_analyzer.py` por:
```python
except Exception as e:
    logger.warning(f"Could not determine installed version for {lib}: {e}")
```

2. **Timeout en subprocess**:
```python
try:
    subprocess.run(cmd, check=True, capture_output=True, timeout=config.subprocess_timeout)
except subprocess.TimeoutExpired:
    logger.error(f"Command timed out after {config.subprocess_timeout}s: {cmd}")
    raise
```

3. **Timeout en requests**:
```python
response = requests.get(url, timeout=config.http_timeout)
```

## Testing Strategy

### Cambios en la estructura de tests

1. Mover los scripts de test de la raíz (`test_*.py`, `detailed_test.py`) a `test/integration/` adaptándolos al formato pytest.
2. Los tests existentes en `test/unit/test_core.py` deben ajustarse al output real del módulo (o viceversa).

### Tests prioritarios a agregar

- Test unitario para la nueva función `sanitize_package_name`
- Test unitario para `SimpleCache` con TTL
- Test que verifica que no se imprime el token en analyzer.py

## Decisiones de Diseño

| Decisión | Razón |
|----------|-------|
| Centralizar sanitización en `utils.py` | Evitar duplicación y mantener consistencia |
| Usar PEP 508 regex para validación | Estándar oficial de Python para nombres de paquetes |
| Cache con TTL en lugar de LRU | Los resultados de vulnerabilidades cambian con el tiempo |
| No migrar a logging en esta iteración | Cambio de alto impacto que merece su propio sprint |
| Mantener backward-compatibility del CLI | Los usuarios no deben notar cambios en la interfaz |
| Eliminar masked token del output | Cualquier porción de un secreto es información útil para un atacante |

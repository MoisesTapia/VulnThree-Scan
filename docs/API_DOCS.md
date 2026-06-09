# API Documentation

VulnThree expone una API REST v1 para integración con CI/CD, CLI y herramientas externas.

## Base URL

```
http://localhost:8080/api/v1
```

## Swagger UI

Swagger UI interactivo disponible en:

```
http://localhost:8080/api/docs
```

Requiere autenticación (login en el portal web). Una vez logueado, puedes probar los endpoints directamente desde el navegador.

## Autenticación

Todos los endpoints (excepto `/health`) requieren un API token en el header `Authorization`:

```
Authorization: Bearer <API_TOKEN>
```

### Obtener un API token

1. Login como admin en el portal web
2. Crear token via API:

```bash
# Crear token (requiere sesión de admin)
curl -X POST http://localhost:8080/auth/tokens \
  -H "Content-Type: application/json" \
  -b "session=<cookie>" \
  -d '{"name": "ci-token", "permissions": "write", "expires_in_days": 90}'
```

Respuesta:
```json
{
  "id": 1,
  "name": "ci-token",
  "token": "dGhpcyBpcyB0aGUgcmF3IHRva2Vu...",
  "permissions": "write",
  "expires_at": "2026-09-08T12:00:00"
}
```

El campo `token` solo se muestra una vez al crearlo. Guárdalo de forma segura.

### Permisos de token

| Permiso | Acceso |
|---------|--------|
| `read` | Listar y consultar escaneos, descargar reportes |
| `write` | Todo read + crear escaneos, subir resultados |
| `admin` | Acceso completo |

---

## Endpoints

### GET /health

Health check del servicio. No requiere autenticación.

```bash
curl http://localhost:8080/api/v1/health
```

**Response 200:**
```json
{"status": "ok"}
```

---

### POST /scans

Crear y ejecutar un escaneo de vulnerabilidades.

**Request body (opción 1 — lista de paquetes):**
```json
{
  "packages": ["flask==2.2.5", "requests==2.31.0", "django"]
}
```

**Request body (opción 2 — contenido requirements.txt):**
```json
{
  "requirements": "flask==2.2.5\nrequests==2.31.0\ndjango==4.2"
}
```

**Response 201:**
```json
{
  "id": 15,
  "scan_type": "requirements",
  "total_packages": 3,
  "total_vulnerabilities": 5,
  "critical_count": 1,
  "high_count": 2,
  "medium_count": 1,
  "low_count": 1,
  "status": "completed",
  "source": "api",
  "started_at": "2026-06-09T12:00:00",
  "completed_at": "2026-06-09T12:00:15",
  "created_at": "2026-06-09T12:00:00",
  "results": [
    {
      "package_name": "flask",
      "package_version": "2.2.5",
      "source": "osv",
      "vuln_id": "GHSA-m2qf-hxjv-5gpq",
      "severity": "high",
      "cvss_score": 7.5,
      "summary": "Denial of service via crafted request"
    }
  ]
}
```

**Errores:**
- `400` — Falta `packages` o `requirements`
- `401` — Token inválido o ausente
- `500` — Error durante la ejecución del escaneo

---

### POST /scans/push

Subir resultados de escaneo pre-computados (desde CLI o herramientas externas).

**Request body:**
```json
{
  "packages_input": "flask==2.2.5\nrequests==2.31.0",
  "results": [
    {
      "package_name": "flask",
      "package_version": "2.2.5",
      "source": "osv",
      "vuln_id": "GHSA-m2qf-hxjv-5gpq",
      "severity": "high",
      "cvss_score": 7.5,
      "summary": "DoS vulnerability"
    }
  ],
  "ci_metadata": {
    "ci": "github_actions",
    "branch": "main",
    "commit": "abc123def456"
  }
}
```

**Response 201:** Mismo formato que `POST /scans`.

**Errores:**
- `400` — Campo `results` faltante o no es una lista
- `401` — Token inválido

---

### POST /scans/lambda-layer

Subir y escanear un archivo ZIP de AWS Lambda Layer.

**Request (multipart/form-data):**
```bash
curl -X POST http://localhost:8080/api/v1/scans/lambda-layer \
  -H "Authorization: Bearer TOKEN" \
  -F "file=@my-layer.zip"
```

**Response 201:** Mismo formato que `POST /scans`.

**Errores:**
- `400` — No se subió archivo, no es ZIP, o no contiene paquetes Python
- `401` — Token inválido
- `500` — Error durante escaneo

**Detección de paquetes:**
El sistema busca en el ZIP:
- `*/<nombre>-<version>.dist-info/METADATA`
- `*/<nombre>-<version>.egg-info/PKG-INFO`
- Fallback: `requirements.txt` dentro del ZIP

---

### GET /scans

Listar escaneos con paginación.

**Query parameters:**
| Param | Tipo | Default | Descripción |
|-------|------|---------|-------------|
| `page` | int | 1 | Página |
| `per_page` | int | 25 | Resultados por página (max 100) |

```bash
curl "http://localhost:8080/api/v1/scans?page=1&per_page=10" \
  -H "Authorization: Bearer TOKEN"
```

**Response 200:**
```json
{
  "scans": [
    {
      "id": 15,
      "scan_type": "requirements",
      "total_packages": 3,
      "total_vulnerabilities": 5,
      "critical_count": 1,
      "high_count": 2,
      "medium_count": 1,
      "low_count": 1,
      "status": "completed",
      "source": "api",
      "created_at": "2026-06-09T12:00:00"
    }
  ],
  "page": 1,
  "pages": 5,
  "total": 120,
  "has_next": true,
  "has_prev": false
}
```

---

### GET /scans/{scan_id}

Obtener detalle completo de un escaneo con todos sus resultados.

```bash
curl http://localhost:8080/api/v1/scans/15 \
  -H "Authorization: Bearer TOKEN"
```

**Response 200:** Formato `ScanFull` (mismo que respuesta de `POST /scans`).

**Errores:**
- `401` — Token inválido
- `404` — Escaneo no encontrado

---

### GET /scans/{scan_id}/report/{format}

Generar y descargar un reporte del escaneo.

**Formatos soportados:**

| Formato | MIME Type | Extensión |
|---------|-----------|-----------|
| `json` | application/json | .json |
| `html` | text/html | .html |
| `pdf` | application/pdf | .pdf |
| `sarif` | application/json | .sarif.json |
| `junit` | application/xml | .xml |

```bash
# Descargar reporte PDF
curl -o report.pdf http://localhost:8080/api/v1/scans/15/report/pdf \
  -H "Authorization: Bearer TOKEN"

# Descargar SARIF para integración con GitHub
curl -o results.sarif.json http://localhost:8080/api/v1/scans/15/report/sarif \
  -H "Authorization: Bearer TOKEN"
```

**Errores:**
- `400` — Formato inválido
- `401` — Token inválido
- `404` — Escaneo no encontrado

---

## Rate Limiting

La API tiene un límite de **60 requests por minuto** por token. Headers de respuesta:

```
X-RateLimit-Limit: 60
X-RateLimit-Remaining: 58
X-RateLimit-Reset: 1686312000
```

Si se excede el límite:
```json
{"error": "Rate limit exceeded. Try again in 45 seconds."}
```
Status: `429 Too Many Requests`

---

## Códigos de Error Comunes

| Código | Significado |
|--------|-------------|
| 400 | Request inválido (body malformado, campos faltantes) |
| 401 | Autenticación requerida o token inválido/expirado |
| 404 | Recurso no encontrado |
| 429 | Rate limit excedido |
| 500 | Error interno del servidor |

Todas las respuestas de error siguen el formato:
```json
{"error": "Descripción del error"}
```

---

## Integración CI/CD

### GitHub Actions

```yaml
name: Security Scan
on: [push]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Scan dependencies
        run: |
          curl -sf -X POST ${{ secrets.VULNTHREE_URL }}/api/v1/scans \
            -H "Authorization: Bearer ${{ secrets.VULNTHREE_TOKEN }}" \
            -H "Content-Type: application/json" \
            -d "{\"requirements\": \"$(cat requirements.txt)\"}" \
            -o scan-result.json

      - name: Check for critical vulnerabilities
        run: |
          CRITICAL=$(jq '.critical_count' scan-result.json)
          if [ "$CRITICAL" -gt "0" ]; then
            echo "::error::Critical vulnerabilities found!"
            jq '.results[] | select(.severity=="critical")' scan-result.json
            exit 1
          fi
```

### GitLab CI

```yaml
security_scan:
  stage: test
  script:
    - |
      curl -sf -X POST ${VULNTHREE_URL}/api/v1/scans \
        -H "Authorization: Bearer ${VULNTHREE_TOKEN}" \
        -H "Content-Type: application/json" \
        -d "{\"requirements\": \"$(cat requirements.txt)\"}" \
        -o scan-result.json
    - |
      CRITICAL=$(jq '.critical_count' scan-result.json)
      if [ "$CRITICAL" -gt "0" ]; then
        echo "Critical vulnerabilities found!"
        exit 1
      fi
  artifacts:
    paths:
      - scan-result.json
```

### Lambda Layer en CI

```yaml
- name: Scan Lambda Layer
  run: |
    curl -sf -X POST ${VULNTHREE_URL}/api/v1/scans/lambda-layer \
      -H "Authorization: Bearer ${VULNTHREE_TOKEN}" \
      -F "file=@dist/layer.zip" \
      -o layer-scan.json
    
    echo "Vulnerabilities found: $(jq '.total_vulnerabilities' layer-scan.json)"
```

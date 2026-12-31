# API Documentation

VulnThree expone una API REST v1 para integración con CI/CD, CLI y herramientas externas.

> Los escaneos y reportes de un proyecto son visibles solo para sus miembros,
> incluidos los administradores de plataforma. Los escaneos heredados sin
> proyecto solo son visibles para su propietario por sesión web. Cada token
> pertenece a un proyecto y nunca da acceso a escaneos de otros proyectos ni a
> los heredados. Un recurso fuera del ámbito devuelve 404.

## Base URL

```
http://localhost:8080/api/v1
```

## Swagger UI

Swagger UI interactivo disponible en:

```
http://localhost:8080/api/docs/
```

La interfaz y la especificación `/api/spec` requieren una sesión web activa de
cualquier usuario autenticado. La especificación ya no se publica desde
`/static/swagger.json`. La sesión no sustituye al token Bearer: para probar
endpoints protegidos desde Swagger hay que autorizar una clave de proyecto.

## Autenticación

Todos los endpoints (excepto `/health`) requieren un API token en el header `Authorization`:

```
Authorization: Bearer <API_TOKEN>
```

### Obtener un API token

1. Inicia sesión y abre **Projects**; crea un proyecto si eres propietario.
2. Abre el proyecto y crea una clave con permiso `read` o `write`. Para
   escritura se requiere membresía `owner` o `analyst`.
3. Copia la clave cuando se muestre: no puede recuperarse después.

Las rutas antiguas de creación global de claves responden `410`. Los
formularios de proyectos requieren sesión y protección CSRF.

### Permisos de token

| Permiso | Acceso |
|---------|--------|
| `read` | Listar y consultar escaneos, descargar reportes |
| `write` | Todo read + crear escaneos, subir resultados |

La membresía actual también debe autorizar la operación: `viewer` puede leer;
`analyst` y `owner` pueden leer y escribir. Retirar a un miembro revoca sus
claves de ese proyecto. Un token no válido, revocado o caducado devuelve 401; un
permiso o rol insuficiente devuelve 403. La API v1 usa exclusivamente Bearer,
no una sesión de navegador. Las solicitudes que modifican el portal con cookies
requieren CSRF, incluso cuando usan JSON.

---

## Endpoints

Los escaneos creados por el seguimiento programado también aparecen en las
consultas existentes, con `scan_type` y `source` iguales a `monitoring`.
Su administración es mediante el portal web, no mediante endpoints API nuevos.
Consulta `coverage`: una ausencia parcial o fallida no confirma reparación.

### POST /scans/composer

Con un token de escritura del proyecto y membresía `owner` o `analyst`, sube
`composer.lock` como campo multipart `file` (máximo 2 MiB y 500 paquetes).
Se requieren las secciones `packages` y `packages-dev`; `composer.json` no
está admitido. Se conservan nombre, versión y ámbito de cada paquete y los
nombres de requisitos entre paquetes para mostrar el árbol; no se conservan
restricciones, URLs ni metadatos del repositorio. Un
requisito no resuelto o virtual no se interpreta como una dependencia instalada.

```bash
curl -H "Authorization: Bearer $VULNTHREE_API_TOKEN" \
  -F "file=@composer.lock" https://portal.example/api/v1/scans/composer
```

La respuesta síncrona `201` contiene `scan_type: "composer"`, `results` y
`coverage`. Cada entrada de cobertura identifica `ecosystem: "composer"`,
`scope: "production"` o `"development"`, `source: "osv"` y un `status`.
Consulta siempre el estado: `201` no garantiza cobertura completa. Las
versiones de rama se marcan `skipped`. Solo se consulta OSV Packagist, lo que
no verifica la cobertura de repositorios privados o alternativos. Los
hallazgos de `results` se relacionan con el ámbito mediante nombre y versión
de su entrada en `coverage`.

Para ejecución en cola, agrega `-F "async=true"` al comando. La respuesta
`202` incluye el escaneo y el encabezado `Location`; consúltalo con
`GET /scans/{id}` y un token de lectura. La cola requiere PostgreSQL y un
worker activo; sin worker el trabajo permanece pendiente.

Errores: `400` entrada o valor `async` inválido; `401` token inválido o
ausente; `403` permisos insuficientes; `500` fallo de ejecución; `503` cola
llena o no disponible.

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
  "packages": ["flask==2.2.5", "requests==2.31.0", "django==4.2"]
}
```

**Request body (opción 2 — contenido requirements.txt):**
```json
{
  "requirements": "flask==2.2.5\nrequests==2.31.0\ndjango==4.2"
}
```

La API es síncrona por defecto. Añade `"async": true` para encolar el
trabajo y recibir `202` con un encabezado `Location`. Consulta esa URL con
un token de lectura; `POST /api/v1/scans/{id}/cancel` solicita la cancelación
con un token de escritura de un miembro autorizado del proyecto. La cancelación
de un trabajo pendiente responde `200`, y la de uno en ejecución responde
`202`; consulta el estado hasta que sea `cancelled`. Un escaneo terminado o
síncrono devuelve `409` al intentar cancelarlo.

La cola requiere PostgreSQL y el worker opcional; sin worker los trabajos
quedan pendientes. Hay un máximo de 100 trabajos activos, 15 minutos y 20 MB
de resultados por intento, y hasta dos intentos ante fallo o interrupción.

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
  "coverage": [
    {"package_name": "flask", "package_version": "2.2.5", "source": "osv",
     "status": "success", "error": null, "recorded_at": "2026-06-09T12:00:15Z"},
    {"package_name": "requests", "package_version": "2.31.0", "source": "osv",
     "status": "success", "error": null, "recorded_at": "2026-06-09T12:00:15Z"},
    {"package_name": "django", "package_version": "4.2", "source": "osv",
     "status": "success", "error": null, "recorded_at": "2026-06-09T12:00:15Z"}
  ],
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
- `400` — Entrada inválida o líneas no admitidas; se rechaza todo el archivo.
- `401` — Token inválido o ausente
- `500` — Error durante la ejecución del escaneo
- `503` — Cola llena o no disponible

---

### POST /versions/compare

Requiere token de escritura de analista o administrador. Compara hasta cinco
versiones exactas con OSV; opcionalmente `recommend: true` consulta PyPI para
seleccionar versiones estables recientes. Esa opción envía el nombre del
paquete a PyPI.

```json
{"package": "django", "current_version": "3.2", "target_versions": ["4.2", "5.0"]}
```

La respuesta incluye hallazgos por versión, diferencias y cobertura. Si una
fuente está incompleta, `new` y `absent` son `null` y no se recomienda una
versión. Un menor número de hallazgos no garantiza seguridad ni compatibilidad.
Errores: `400` entrada inválida, `404` sin candidatas, `502` proveedor
inaccesible.

### AWS Inspector

La integración utiliza cuentas y regiones configuradas por un administrador de
plataforma mediante roles IAM. El proyecto solo ve hallazgos y cobertura de
recursos autorizados explícitamente; los hallazgos que mezclan recursos
autorizados y no autorizados se excluyen.

- `GET /inspector/syncs?account_id=<UUID>`: historial paginado (`page`,
  `per_page`, máximo 100); el UUID identifica la conexión configurada.
- `POST /inspector/syncs`: encola una sincronización con token de escritura y
  JSON `{"account_id": "<UUID>"}`;
  responde `202` con `Location`. Es necesario activar el worker AWS.
- `GET /inspector/syncs/{id}`: snapshot filtrado por los permisos actuales del
  proyecto, con hallazgos, cobertura y errores; requiere token de lectura.

Una cuenta sin recursos autorizados o una sincronización ajena devuelve `404`.
Inspector importa solo hallazgos activos y puede ofrecer
cobertura incompleta; una lista vacía no demuestra ausencia de riesgos.

---

### POST /scans/push

Subir resultados de escaneo pre-computados (desde CLI o herramientas externas).
La cobertura es declarada por el cliente, no verificada por el servidor. Sin
`coverage`, el resultado se conserva como `partial`. Con cobertura, debe
incluir todas las entradas y fuentes correspondientes a los hallazgos.
Para Composer, indica `"ecosystem": "composer"` y envía en `packages_input`
un JSON de lock con `packages` y `packages-dev`. La cobertura es obligatoria
para todos los paquetes, con `ecosystem: "composer"`, `source: "osv"` y el
`scope` correspondiente; las versiones de rama deben tener estado `skipped`.
El servidor conserva un snapshot limitado a nombre y versión. El CLI prepara
este contrato automáticamente con `--composer-lock composer.lock --push`.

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
  "coverage": [
    {"package_name": "flask", "package_version": "2.2.5", "source": "osv",
     "status": "success", "error": null, "recorded_at": "2026-06-09T12:00:15Z"},
    {"package_name": "requests", "package_version": "2.31.0", "source": "osv",
     "status": "success", "error": null, "recorded_at": "2026-06-09T12:00:15Z"}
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

Para encolar este escaneo, incluye el campo multipart `async=true`; usa el
mismo seguimiento y cancelación descritos en `POST /scans`.

**Request (multipart/form-data):**
```bash
curl -X POST http://localhost:8080/api/v1/scans/lambda-layer \
  -H "Authorization: Bearer TOKEN" \
  -F "file=@my-layer.zip"
```

**Response 201:** Mismo formato que `POST /scans`.

**Errores:**
- `400` — No se subió archivo, el ZIP es inválido, excede los límites o no contiene paquetes Python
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

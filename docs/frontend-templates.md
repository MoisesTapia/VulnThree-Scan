# Frontend Templates

La interfaz web de VulnThree utiliza plantillas Jinja2 con Tailwind CSS (dark theme), HTMX para interactividad sin recargas, y Alpine.js para estado reactivo del cliente.

## Stack Tecnológico

| Tecnología | Versión | Propósito |
|-----------|---------|-----------|
| Tailwind CSS | CDN (latest) | Estilos utility-first, tema oscuro |
| HTMX | 1.9.12 | Actualizaciones parciales del DOM |
| HTMX json-enc | 1.9.12 | Envío de forms como JSON |
| Alpine.js | 3.x | Estado reactivo ligero |
| Font Awesome | 6.4.0 | Iconografía |
| Jinja2 | (Flask built-in) | Templates server-side |

## Estructura de Archivos

```
web/templates/
├── base.html                   # Layout base (nav, flash messages, footer)
├── login.html                  # Formulario de login
├── register.html               # Formulario de registro
├── dashboard.html              # Panel principal con métricas
├── index.html                  # Página legacy (standalone)
├── admin/
│   └── settings.html           # Configuración AI (admin only)
├── scans/
│   ├── history.html            # Historial + formularios de nuevo escaneo
│   └── detail.html             # Detalle con vulns, deps, AI, exports
└── partials/
    ├── scan_result.html        # Resultado de escaneo (HTMX)
    ├── ai_analysis.html        # Resultado análisis AI (HTMX)
    ├── ai_status.html          # Disponibilidad AI (HTMX)
    └── dependency_tree.html    # Árbol de dependencias (HTMX)
```

## Layout Base (`base.html`)

Todas las páginas autenticadas extienden `base.html`:

- **Navegación** sticky con: Dashboard, Scans, Settings (admin only)
- **Flash messages** descartables con categorías (error/success/info)
- **Footer** con copyright
- **Mobile responsive** con menú hamburguesa (Alpine.js)

```html
{% extends "base.html" %}
{% block title %}Mi Página — VulnThree{% endblock %}
{% block content %}...{% endblock %}
```

## Páginas Principales

### Login / Register

- Login: POST a `/auth/login`, enlace a registro
- Register: POST a `/auth/register`, validación de contraseña (12+ chars), enlace a login

### Dashboard

- Severity cards (4 columnas): Critical, High, Medium, Low
- Stats: Libraries scanned, Trend (↑/↓/=), Total vulns
- Recent scans table (10 últimos, clicables)

### Historial de Escaneos

Formularios con tabs (Alpine.js):

1. **Single Package** — nombre + versión, HTMX POST JSON
2. **Requirements File** — textarea, HTMX POST JSON
3. **Lambda Layer** — file upload ZIP, HTMX POST multipart

Tabla paginada con todos los escaneos.

### Detalle de Escaneo

Por cada paquete:
- **Vulnerabilidades**: tabla con ID, severity, CVSS, source, summary
- **Dependencies**: botón que carga declaraciones de PyPI inline (HTMX POST), sin ejecutar paquetes.
  Para escanear una dependencia debe proporcionarse una versión exacta.
- **AI Analysis**: botón que ejecuta análisis inline (HTMX POST)
- **Export**: JSON, HTML, PDF, SARIF, JUnit

Los estilos Tailwind se sirven localmente desde `web/static/css/app.css`.
Después de cambiar clases en plantillas o scripts, ejecuta `npm ci --ignore-scripts`
y `npm run build:css`, y conserva el CSS generado. Los scripts externos usan
versiones fijas y SRI; si el CDN no está disponible, esas funciones no cargan.

### Admin Settings

Panel para configurar AI provider y API keys:
- Selector de proveedor (OpenAI/Gemini/Claude/Disabled)
- Inputs de API keys (password fields)
- Keys almacenadas encriptadas (Fernet)
- Botón para eliminar keys individuales

## Partials HTMX

Fragmentos HTML devueltos por el server cuando detecta `HX-Request` header.

| Partial | Endpoint(s) | Uso |
|---------|-------------|-----|
| `scan_result.html` | POST `/scans/single`, `/scans/requirements`, `/scans/lambda-layer` | Resultado inline tras escaneo |
| `ai_analysis.html` | POST `/ai/analyze/library`, `/ai/analyze/report` | Análisis AI inline |
| `ai_status.html` | GET `/ai/status` | Check de disponibilidad + botón full report |
| `dependency_tree.html` | POST `/scans/dependencies/<pkg>` | Declaraciones y origen de metadatos de PyPI |

### Patrón de detección

```python
if request.headers.get("HX-Request"):
    return render_template("partials/scan_result.html", scan=scan, error=None)
return jsonify(_serialize_scan(scan)), 201
```

## Flujos de Interacción

### Escaneo de Lambda Layer
```
[Tab Lambda Layer] → Upload ZIP (multipart)
                   → Backend extrae paquetes del ZIP
                   → Ejecuta escaneo de vulnerabilidades
                   → Devuelve partials/scan_result.html
                   → HTMX inserta en #scan-results
```

### Árbol de Dependencias
```
[Botón "Dependencies"] → POST /scans/dependencies/flask?version=2.2.5&scan_id=<id>
                       → Backend consulta y valida los metadatos de PyPI, sin ejecutar paquetes
                       → Devuelve partials/dependency_tree.html
                       → HTMX inserta inline bajo el paquete
                       → Cada dep tiene botón "Scan" → POST /scans/single
```

### AI Analysis
```
[Botón "Analyze with AI"] → POST /ai/analyze/library
                           → Backend consulta provider (DB key > .env key)
                           → Devuelve partials/ai_analysis.html
                           → HTMX inserta inline
```

## Alpine.js

- `mobileMenu` toggle en `<body>`
- `scanType` tabs ('single' | 'requirements' | 'lambda')
- `show` para flash message dismissal
- `open` para collapsible package cards

## Rutas con Templates

| Ruta | Template | Rol |
|------|----------|-----|
| `GET /` | Redirect → `/dashboard/` | — |
| `GET /auth/login` | `login.html` | — |
| `GET /auth/register` | `register.html` | — |
| `GET /dashboard/` | `dashboard.html` | viewer |
| `GET /scans/` | `scans/history.html` | viewer |
| `GET /scans/<id>` | `scans/detail.html` | viewer |
| `GET /admin/settings` | `admin/settings.html` | admin |

## Rutas HTMX (Partials)

| Ruta | Partial | Trigger |
|------|---------|---------|
| `POST /scans/single` | `scan_result.html` | Form submit |
| `POST /scans/requirements` | `scan_result.html` | Form submit |
| `POST /scans/lambda-layer` | `scan_result.html` | File upload |
| `POST /scans/dependencies/<pkg>` | `dependency_tree.html` | Button click |
| `GET /ai/status` | `ai_status.html` | Page load |
| `POST /ai/analyze/library` | `ai_analysis.html` | Button click |
| `POST /ai/analyze/report` | `ai_analysis.html` | Button click |

## Content Negotiation

Los endpoints `/dashboard/`, `/scans/`, y `/scans/<id>` soportan:
- `Accept: text/html` → Template HTML (browser)
- `Accept: application/json` → JSON (API consumers)

## Tema Visual

Dark theme con Tailwind grays:

| Elemento | Clase |
|----------|-------|
| Background | `bg-gray-900` |
| Cards | `bg-gray-800` |
| Borders | `border-gray-700` |
| Texto principal | `text-gray-100` |
| Texto secundario | `text-gray-400` |

### Colores de Severidad

| Severidad | Badge | Texto |
|-----------|-------|-------|
| Critical | `bg-red-900/50` | `text-red-400` |
| High | `bg-orange-900/50` | `text-orange-400` |
| Medium | `bg-yellow-900/50` | `text-yellow-400` |
| Low | `bg-blue-900/50` | `text-blue-400` |

## Responsividad

- Grids: 1 col (mobile) → 2-4 cols (desktop)
- Tablas: `overflow-x-auto` para scroll horizontal
- Nav: hamburguesa en `md:hidden`
- Breakpoints: SM / MD / LG

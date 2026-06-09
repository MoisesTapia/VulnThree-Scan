# Web Interface

VulnThree incluye un portal web completo con autenticación, RBAC, escaneo de vulnerabilidades, análisis AI, y generación de reportes.

## Inicio Rápido con Docker Compose

```bash
# Copiar y configurar variables de entorno
cp .env.example .env  # o editar .env directamente

# Levantar todos los servicios
docker compose up -d

# Acceder al portal
open http://localhost:8080
```

### Credenciales por defecto

| Campo | Valor |
|-------|-------|
| Usuario | `admin` |
| Contraseña | `Admin123!@#secure` |

Se crean automáticamente en el primer arranque. Configurables via `.env`:

```env
ADMIN_USERNAME=admin
ADMIN_PASSWORD=Admin123!@#secure
ADMIN_EMAIL=admin@vulnthree.local
```

## Arquitectura

```
┌─────────────┐    ┌─────────────┐    ┌─────────────┐
│   Browser   │    │  Flask/     │    │ PostgreSQL  │
│  (Tailwind  │───▶│  Gunicorn   │───▶│             │
│  HTMX/Alpine)   │  Port 8080  │    │  Port 5432  │
└─────────────┘    └──────┬──────┘    └─────────────┘
                          │
                          ▼
                   ┌─────────────┐
                   │    Redis    │
                   │  Port 6379  │
                   └─────────────┘
```

## Autenticación y Roles

### Sistema de roles (RBAC)

| Rol | Permisos |
|-----|----------|
| `viewer` | Ver dashboard, historial de escaneos, detalle |
| `analyst` | Todo viewer + ejecutar escaneos |
| `admin` | Todo analyst + gestionar tokens, settings, usuarios |

### Seguridad

- Contraseñas: bcrypt hash, mínimo 12 chars con mayúscula, número y especial
- Bloqueo de cuenta: 5 intentos fallidos → lockout 15 minutos
- Rate limiting: 200 req/hora por defecto
- Sesiones: 8 horas de duración

## Funcionalidades

### Dashboard (`/dashboard/`)

- Cards de severidad (Critical, High, Medium, Low)
- Indicador de tendencia (comparación con scan anterior)
- Estadísticas de librerías escaneadas
- Tabla de escaneos recientes (últimos 10)

### Escaneos (`/scans/`)

Tres modos de escaneo disponibles:

1. **Single Package** — Escanea un paquete individual con versión opcional
2. **Requirements File** — Pega contenido de requirements.txt
3. **Lambda Layer** — Sube un ZIP de AWS Lambda Layer

#### Escaneo de Lambda Layers

Sube un archivo ZIP de una Lambda Layer de AWS. El sistema:
- Extrae automáticamente los paquetes instalados (`.dist-info/METADATA`)
- Identifica nombres y versiones de cada dependencia
- Ejecuta escaneo de vulnerabilidades sobre todos los paquetes encontrados

Compatible con la estructura estándar de Lambda Layers:
```
python/
└── lib/
    └── python3.x/
        └── site-packages/
            ├── requests-2.31.0.dist-info/
            ├── flask-3.0.0.dist-info/
            └── ...
```

### Detalle de Escaneo (`/scans/<id>`)

- Resumen con métricas y severidades
- Vulnerabilidades agrupadas por paquete (collapsible)
- **Árbol de dependencias**: Botón "Dependencies" por paquete que muestra sus dependencias transitivas inline, con opción de escanear cada una
- **Análisis AI**: Botón "Analyze with AI" por paquete y para el reporte completo
- **Exportación**: JSON, HTML, PDF, SARIF, JUnit

### Configuración AI (`/admin/settings`)

Solo accesible para admins. Permite configurar el proveedor de AI:

| Proveedor | Modelo | Variable |
|-----------|--------|----------|
| OpenAI | GPT-4o-mini | `OPENAI_API_KEY` |
| Google Gemini | Gemini 1.5 Flash | `GEMINI_API_KEY` |
| Anthropic Claude | Claude Sonnet | `ANTHROPIC_API_KEY` |

**Doble configuración**: Se puede configurar desde el `.env` O desde el panel web. El panel web tiene prioridad. Las keys se almacenan encriptadas (Fernet/AES-256) en la base de datos.

## API REST (`/api/v1/`)

Requiere API token (generado por admins en `/auth/tokens`).

| Método | Endpoint | Descripción |
|--------|----------|-------------|
| GET | `/api/v1/health` | Health check (sin auth) |
| POST | `/api/v1/scans` | Crear escaneo (packages o requirements) |
| POST | `/api/v1/scans/push` | Subir resultados pre-computados del CLI |
| POST | `/api/v1/scans/lambda-layer` | Subir y escanear Lambda Layer ZIP |
| GET | `/api/v1/scans` | Listar escaneos (paginado) |
| GET | `/api/v1/scans/:id` | Detalle de escaneo |
| GET | `/api/v1/scans/:id/report/:fmt` | Descargar reporte (json/html/pdf/sarif/junit) |

### Ejemplo: Escanear Lambda Layer desde CLI

```bash
curl -X POST http://localhost:8080/api/v1/scans/lambda-layer \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -F "file=@my-lambda-layer.zip"
```

### Ejemplo: Escanear paquetes

```bash
curl -X POST http://localhost:8080/api/v1/scans \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"packages": ["flask==2.2.5", "django==4.2"]}'
```

## Rutas del Portal Web

### Páginas HTML

| Ruta | Descripción | Rol |
|------|-------------|-----|
| `GET /` | Redirect → `/dashboard/` | — |
| `GET /auth/login` | Login | — |
| `GET /auth/register` | Registro | — |
| `GET /auth/logout` | Logout | auth |
| `GET /dashboard/` | Dashboard | viewer |
| `GET /scans/` | Historial + nuevo escaneo | viewer |
| `GET /scans/<id>` | Detalle de escaneo | viewer |
| `GET /scans/dependencies/<pkg>` | Árbol de dependencias | viewer |
| `GET /admin/settings` | Configuración AI | admin |

### Endpoints de Escaneo (HTMX/JSON)

| Ruta | Descripción | Rol |
|------|-------------|-----|
| `POST /scans/single` | Escaneo de paquete individual | analyst |
| `POST /scans/requirements` | Escaneo de requirements.txt | analyst |
| `POST /scans/lambda-layer` | Upload y escaneo de Lambda Layer | analyst |

### Endpoints AI

| Ruta | Descripción | Rol |
|------|-------------|-----|
| `GET /ai/status` | Check si AI está disponible | auth |
| `POST /ai/analyze/library` | Análisis AI de un paquete | auth |
| `POST /ai/analyze/report` | Análisis AI del reporte completo | auth |

## Variables de Entorno

```env
# Servidor
WEB_PORT=8080
FLASK_ENV=production
SECRET_KEY=change-me-in-production

# Base de datos
DATABASE_URL=postgresql://vulnthree:vulnthree@db:5432/vulnthree
POSTGRES_PASSWORD=vulnthree

# Cache
REDIS_URL=redis://redis:6379/0

# AI Provider (openai | gemini | claude)
AI_PROVIDER=
OPENAI_API_KEY=
GEMINI_API_KEY=
ANTHROPIC_API_KEY=

# Admin seed
ADMIN_USERNAME=admin
ADMIN_PASSWORD=Admin123!@#secure
ADMIN_EMAIL=admin@vulnthree.local

# Gunicorn
GUNICORN_WORKERS=2
GUNICORN_TIMEOUT=120
```

## Troubleshooting

| Problema | Solución |
|----------|----------|
| Puerto 8080 en uso | Cambiar `WEB_PORT` en `.env` |
| Worker timeout | Aumentar `GUNICORN_TIMEOUT` en `.env` |
| `flask: not found` en container | Rebuild con `docker compose build --no-cache web` |
| AI no disponible | Configurar `AI_PROVIDER` + API key en `.env` o en `/admin/settings` |
| Account locked | Esperar 15 min o reiniciar el container (se limpia con migration) |
| Lambda Layer sin paquetes | Verificar que el ZIP contiene `python/lib/python3.x/site-packages/` |

# Docker

## Docker Compose (Recomendado)

El proyecto incluye un `docker-compose.yml` que levanta PostgreSQL, Redis y la aplicación web.

### Inicio rápido

```bash
# Configurar variables de entorno
cp .env.example .env
# Editar .env según necesidad

# Levantar todo
docker compose up -d

# Ver logs
docker compose logs -f web

# Parar
docker compose down
```

La app estará disponible en `http://localhost:8080` (configurable via `WEB_PORT`).

### Servicios

| Servicio | Imagen | Puerto | Propósito |
|----------|--------|--------|-----------|
| `web` | Build local (`Dockerfile.web`) | 8080 | App Flask + Gunicorn |
| `db` | `postgres:16-alpine` | 5432 | Base de datos principal |
| `redis` | `redis:7-alpine` | 6379 | Rate limiting y cache |

### Primer arranque

Al levantar por primera vez:
1. PostgreSQL inicializa la base de datos
2. Flask ejecuta migraciones Alembic (`flask db upgrade`)
3. Se crea el usuario admin automáticamente (`flask seed-admin`)
4. Gunicorn arranca en el puerto 8080

### Variables de entorno

```env
# Puerto del portal web
WEB_PORT=8080

# PostgreSQL
POSTGRES_PASSWORD=vulnthree

# Flask
FLASK_ENV=production
SECRET_KEY=change-me-in-production

# Admin (creado en primer arranque)
ADMIN_USERNAME=admin
ADMIN_PASSWORD=Admin123!@#secure
ADMIN_EMAIL=admin@vulnthree.local

# AI (opcional)
AI_PROVIDER=openai
OPENAI_API_KEY=sk-...

# Gunicorn
GUNICORN_WORKERS=2
GUNICORN_TIMEOUT=120
```

### Rebuild

Después de cambios en el código o `requirements.txt`:

```bash
docker compose build --no-cache web
docker compose up -d
```

### Volúmenes

| Volumen | Propósito |
|---------|-----------|
| `pgdata` | Persistencia de PostgreSQL |

Para reset completo de la DB:
```bash
docker compose down -v
docker compose up -d
```

## Build Standalone

### Imagen Web

```bash
docker build -f Dockerfile.web -t vulnthree-web .
docker run --rm -p 8080:8080 \
  -e DATABASE_URL=postgresql://... \
  -e REDIS_URL=redis://... \
  vulnthree-web
```

### Imagen CLI

```bash
docker build -t vulnthree-scan .
```

#### Escanear un paquete
```bash
docker run --rm -v $(pwd)/reports:/app/reports \
  vulnthree-scan -sl flask==2.0.0
```

#### Escanear requirements.txt
```bash
docker run --rm -v $(pwd):/app \
  vulnthree-scan -sr requirements.txt
```

#### Generar todos los reportes
```bash
docker run --rm -v $(pwd)/reports:/app/reports \
  vulnthree-scan -sl django==3.2.0 -oa
```

#### Diagrama de dependencias
```bash
docker run --rm -v $(pwd)/reports:/app/reports \
  vulnthree-scan -sl django==3.2.0 -d
```

## Multi-stage Build

El `Dockerfile.web` usa multi-stage:

1. **Builder stage**: Instala dependencias de compilación (gcc, libpq-dev), crea venv en `/app/venv`
2. **Runtime stage**: Imagen slim con solo librerías runtime, copia el venv ya construido

Esto resulta en una imagen final más pequeña y segura.

## Seguridad

- Ejecuta como usuario no-root (`vulnuser`)
- Imagen base minimal (`python:3.11-slim`)
- Sin herramientas innecesarias en runtime
- Permisos estrictos en archivos
- Healthchecks en DB y Redis

## Troubleshooting

| Problema | Solución |
|----------|----------|
| `bind: address already in use` | Cambiar `WEB_PORT=8081` en `.env` |
| `flask: not found` | Rebuild: `docker compose build --no-cache web` |
| Worker timeout/killed | Aumentar `GUNICORN_TIMEOUT=180` en `.env` |
| DB connection refused | Esperar a que el healthcheck pase: `docker compose logs db` |
| Permisos en `/app` | Se resuelve con `chown -R vulnuser:vulnuser /app` en Dockerfile |

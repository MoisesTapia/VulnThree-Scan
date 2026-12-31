# Docker

## Docker Compose (Recomendado)

El proyecto incluye un `docker-compose.yml` que levanta PostgreSQL, Redis y la aplicación web.

### Inicio rápido

```bash
# Crear la configuración solo si aún no existe
cp -n .env.example .env
# Inyectar SECRET_KEY, POSTGRES_PASSWORD y las credenciales iniciales únicas
# ADMIN_USERNAME y ADMIN_PASSWORD mediante el mecanismo seguro del entorno.

# Levantar todo
docker compose up -d

# Ver logs
docker compose logs -f web

# Parar
docker compose down
```

El puerto local es `8080` (configurable mediante `WEB_PORT`). En producción,
usar HTTPS detrás de un proxy: las cookies de sesión requieren HTTPS. Para
desarrollo local sin HTTPS se puede usar `FLASK_ENV=development` sin exponerlo
a redes no confiables.

### Servicios

| Servicio | Imagen | Puerto | Propósito |
|----------|--------|--------|-----------|
| `web` | Build local (`Dockerfile.web`) | 8080 | App Flask + Gunicorn |
| `db` | `postgres:16-alpine` | 5432 | Base de datos principal |
| `redis` | `redis:7-alpine` | 6379 | Rate limiting y cache |

Redis también mantiene los registros temporales de sesiones web. Si no está
disponible, la autenticación web falla; perder sus datos cierra las sesiones
afectadas. Todas las instancias web deben utilizar el mismo Redis.

### Primer arranque

Al levantar por primera vez:
1. PostgreSQL inicializa la base de datos
2. Flask ejecuta migraciones Alembic (`flask db upgrade`)
3. Si no hay administrador, `flask seed-admin` exige `ADMIN_USERNAME` y
   `ADMIN_PASSWORD` y crea la cuenta; no existen credenciales predeterminadas
4. Gunicorn arranca en el puerto 8080

En reinicios se conserva la cuenta existente. Una cuenta administrativa con
contraseña predeterminada antigua bloquea el arranque hasta su rotación. Ver
[administrador inicial y rotación](web-interface.md#administrador-inicial-y-rotación).
No almacenar secretos en `.env` ni versionarlo: usa un gestor de secretos o
credenciales temporales de la plataforma. Compose propaga las variables
sensibles documentadas desde el entorno a los servicios correspondientes;
no uses `docker compose config` en logs públicos, pues muestra su contenido.
Usa una contraseña PostgreSQL segura con caracteres compatibles con URL (por
ejemplo, una generada con `secrets.token_urlsafe`), ya que se incorpora a la
URL de conexión. Compose exige que `POSTGRES_PASSWORD` no esté vacía y no
proporciona una contraseña predeterminada; no valida su fortaleza. Una
instalación existente debe seguir usando su contraseña actual hasta rotarla
en PostgreSQL. Cambiarla solo en el entorno no actualiza la contraseña de un
volumen PostgreSQL ya inicializado y puede impedir la conexión.

### Variables de entorno

```env
# Puerto del portal web
WEB_PORT=8080

# PostgreSQL
POSTGRES_PASSWORD=<inyectar-de-forma-segura>

# Flask
FLASK_ENV=production
SECRET_KEY=<inyectar-de-forma-segura>

# Admin (proporcionar valores únicos de forma segura en el primer arranque)
ADMIN_USERNAME=
ADMIN_PASSWORD=
ADMIN_EMAIL=

# AI (opcional)
AI_EXTERNAL_ANALYSIS_ENABLED=false
OPENAI_API_KEY=<inyectar-de-forma-segura>

# Gunicorn
GUNICORN_WORKERS=2
GUNICORN_TIMEOUT=120
```

Un administrador debe configurar `AI_EXTERNAL_ANALYSIS_ENABLED=true` para
autorizar el envío de metadatos de paquetes y vulnerabilidades al proveedor
externo y seleccionar explícitamente el proveedor en **Settings**. Si no hay
una selección guardada, la IA queda deshabilitada incluso cuando se configuró
anteriormente `AI_PROVIDER` en el entorno. Solo analistas y administradores pueden solicitar análisis, con un
límite compartido de 10 solicitudes por usuario y hora. La configuración de un
proveedor por sí sola no habilita el envío.

En producción, el arranque rechaza `SECRET_KEY` vacío, predeterminado o de
menos de 32 bytes. Estos controles no comprueban su aleatoriedad ni unicidad:
genera una clave aleatoria diferente por instalación e inyecta la misma clave
en todas sus instancias web y workers mediante un gestor de secretos.
Las sesiones duran 15 minutos desde el inicio; la antigua variable
`SESSION_LIFETIME_HOURS` ya no modifica este límite. Consulta los detalles de
las [sesiones](web-interface.md#seguridad).
Compose no configura un proxy TLS ni restringe el puerto web publicado a ese
proxy. Configura ambos para producción, junto con `FORWARDED_ALLOW_IPS` y
`X-Forwarded-Proto`, como se explica en la documentación de sesiones.

### Rebuild

Después de cambios en el código o `requirements.txt`:

```bash
docker compose build --no-cache web
docker compose up -d
```

### AWS Inspector (opcional)

La integración consulta las cuentas y regiones configuradas, sin activar
Inspector ni modificar recursos. Un administrador de plataforma registra cada
cuenta y región con el ARN de un rol IAM y autoriza recursos concretos a cada
proyecto en la página AWS. Las cuentas antiguas y los snapshots anteriores no
se vinculan automáticamente.

El worker necesita una identidad temporal obtenida de la cadena estándar de
AWS con permiso `sts:AssumeRole` para los roles configurados. La política de
confianza de cada rol debe permitir esa identidad y, si se configura, exigir el
`ExternalId` correspondiente. El rol asumido necesita `inspector2:ListFindings`
e `inspector2:ListCoverage`; se verifica su cuenta mediante
`sts:GetCallerIdentity`. No copies claves de larga duración en `.env` ni en la
imagen. Valida las políticas y la configuración antes de ejecutar el worker.

Después de arrancar la web y aplicar las migraciones, habilita explícitamente
el worker:

```bash
docker compose --profile aws up -d --build aws-worker
docker compose --profile aws logs -f aws-worker
```

El worker revisa la cola cada minuto y sincroniza cada cuenta con recursos
autorizados cada 24 horas desde el último intento; una solicitud manual de un
miembro autorizado puede adelantarla. Usa un
bloqueo de PostgreSQL para evitar ejecuciones simultáneas. Si el worker no está
activo, las solicitudes quedan pendientes. Fallos y páginas incompletas se
registran sin presentarlos como resultados limpios. La interfaz muestra hasta
100 registros por tipo y permite descargar el snapshot filtrado para el
proyecto; cada consulta
se limita a 10.000 registros y señala truncamiento. Los snapshots persisten
sin retención automática configurada.

Solo se importan hallazgos `ACTIVE` y cobertura comunicada por Inspector;
ausencia de hallazgos o de registros de cobertura no prueba que todos los
recursos hayan sido analizados. La integración todavía no descarga ni agrupa
Lambda Layers. La conectividad y permisos reales deben validarse en la cuenta
AWS antes de usarla en producción.

### Cola de escaneos (opcional)

La API conserva el comportamiento síncrono por defecto. Para habilitar los
escaneos asíncronos, arranca el worker de PostgreSQL:

```bash
docker compose --profile scans up -d --build scan-worker
docker compose --profile scans logs -f scan-worker
```

La API acepta `"async": true` y responde 202 con `Location`; para Lambda Layers
el campo multipart es `async=true`. Se consulta el estado y se cancela según
[la documentación de la API](API_DOCS.md). Sin worker, los trabajos quedan
pendientes. Para que los formularios web también utilicen la cola, define
`SCAN_ASYNC_WEB_ENABLED=true` en el entorno de Compose y recrea el servicio
web; deja el worker activo. El modo predeterminado es `false`.

La cola admite hasta 100 trabajos activos y un worker ejecuta uno a la vez,
coordinado mediante PostgreSQL. Cada intento tiene 15 minutos y la salida está
limitada a 20 MB; se permiten dos intentos ante interrupciones, timeout o fallo
del proceso. Una respuesta parcial de proveedores no se reintenta como error
del worker. La cancelación de un trabajo en ejecución es solicitada y el worker
la aplica al supervisar el proceso. Los trabajos no tienen retención automática.
El escaneo síncrono sigue estando sujeto al timeout de la solicitud.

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
  -e SECRET_KEY -e ADMIN_USERNAME -e ADMIN_PASSWORD \
  vulnthree-web
```

Las variables sin `=valor` deben estar configuradas de forma segura en el
entorno de quien ejecuta Docker.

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
  vulnthree-scan -sl django==3.2.0 -d --allow-unsafe-build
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

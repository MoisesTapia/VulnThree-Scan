# Web Interface

VulnThree incluye un portal web completo con autenticación, RBAC, escaneo de vulnerabilidades, análisis AI, y generación de reportes.

## Inicio Rápido con Docker Compose

```bash
# Crear la configuración solo si aún no existe
cp -n .env.example .env
# Inyectar SECRET_KEY, POSTGRES_PASSWORD, ADMIN_USERNAME y ADMIN_PASSWORD
# mediante un canal seguro; revisar FLASK_ENV antes de arrancar.

# Levantar todos los servicios
docker compose up -d

```

En producción, acceder mediante HTTPS detrás de un proxy configurado para ello:
las cookies de sesión de producción requieren HTTPS. Para desarrollo local
sin HTTPS se puede usar `FLASK_ENV=development`; no exponer ese modo a redes
no confiables.

### Administrador inicial y rotación

No existen credenciales administrativas predeterminadas. Si no hay ningún
administrador, `ADMIN_USERNAME` y `ADMIN_PASSWORD` son obligatorios durante
el primer arranque; `ADMIN_EMAIL` es opcional. Elegir una contraseña única de
12 o más caracteres, con mayúscula, número y carácter especial, de hasta
72 bytes UTF-8. Las contraseñas de ejemplo y predeterminadas antiguas se
rechazan.

El archivo `.env` está excluido del seguimiento actual, pero podría permanecer
en el historial: no guardar ni confirmar secretos en él. Inyectar los valores
sensibles mediante el mecanismo seguro del entorno. Los reinicios con un
administrador existente no crean otro ni cambian su contraseña, aunque cambien
o se retiren esas variables.

Si un administrador existente conserva una contraseña predeterminada antigua,
el arranque se detiene. Para cambiarla, o para una rotación posterior, ejecutar
en una terminal interactiva:

```bash
docker compose run --rm --entrypoint flask web reset-admin-password --username NOMBRE_ADMIN
docker compose up -d web
```

La contraseña se solicita dos veces sin mostrarla. Esta operación no revoca
automáticamente sesiones ni tokens existentes; gestionar su revocación por
separado. La aplicación antigua `web/app.py` está deshabilitada; la base SQLite
antigua no se migra automáticamente al portal actual.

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

Los escaneos, su historial, reportes y análisis de IA son privados para su
propietario. Los administradores pueden consultar todos, incluidos registros
antiguos sin propietario; estos últimos no son visibles para otros usuarios.
Los tokens de API heredan el ámbito de visibilidad de su usuario propietario.
También se limitan por sus permisos y el rol del propietario: lectura para
`viewer` y lectura/escritura para `analyst` y `admin`, según el permiso del token.
Las solicitudes a escaneos inexistentes o fuera de ese ámbito devuelven 404.

### Seguridad

- Contraseñas: bcrypt hash, mínimo 12 chars con mayúscula, número y especial
- Bloqueo de cuenta: 5 intentos fallidos → lockout 15 minutos
- Rate limiting: 200 req/hora por defecto
- Sesiones autenticadas: expiran tras ocho horas de inactividad por defecto;
  la actividad renueva el plazo. `SESSION_LIFETIME_HOURS` configura un número
  entero positivo de horas en producción.
- CSRF: formularios y solicitudes con sesión requieren un token; el cierre de sesión usa POST.

Las sesiones usan cookies firmadas por Flask, almacenadas en el navegador; su
contenido no está cifrado. En producción incluyen `Secure`, `HttpOnly` y
`SameSite=Lax`. Cada inicio de sesión tiene un registro temporal en Redis:
cerrar sesión revoca ese registro, incluso para copias de la cookie, sin cerrar
las demás sesiones del usuario. La primera actualización con este mecanismo
requiere que los usuarios vuelvan a iniciar sesión. No existe una interfaz para
listar o revocar otras sesiones; los tokens de API se gestionan por separado.
Rotar `SECRET_KEY` invalida todas las cookies de sesión existentes.

Redis debe estar disponible para autenticar sesiones web y compartirse entre
las instancias del portal. Si se pierden sus registros (por ejemplo, al vaciar
la base o al reiniciar un Redis sin persistencia), las sesiones afectadas se
cierran. Si Redis falla, no se acepta la sesión y se registra el error. La
renovación y el vencimiento del registro siguen el intervalo de inactividad.

En producción, usa una `SECRET_KEY` aleatoria y única por instalación,
compartida de forma segura entre las instancias. El arranque rechaza claves
vacías, solo con espacios, con prefijos de ejemplo o de menos de 32 bytes,
pero no verifica su aleatoriedad ni unicidad. Docker configura producción por
defecto; fuera de Docker, establece explícitamente `FLASK_ENV=production`,
pues la fábrica usa `development` si no se define.

Para que Flask reconozca HTTPS detrás de un proxy, configura Gunicorn con
`FORWARDED_ALLOW_IPS` indicando únicamente las direcciones IP confiables del
proxy, y haz que este sobrescriba `X-Forwarded-Proto` con `https` y elimine las
demás cabeceras de esquema reenviado suministradas por el cliente. Restringe el
acceso al puerto de Gunicorn para que solo lo alcance el proxy; el puerto web
publicado por Compose no está restringido de esa manera por defecto. No confíes
en cabeceras enviadas directamente por clientes. Sin esta configuración,
Flask puede tratar la solicitud como HTTP y omitir la comprobación estricta del
referente HTTPS de CSRF. Verifica certificados, conectividad y aislamiento en
el entorno real antes de publicarlo.

### Retención y auditoría de reportes

Los reportes nuevos se generan en archivos temporales privados y se cierran
después de la respuesta; su metadata se conserva hasta borrar el escaneo.
Se audita la preparación exitosa o fallida con actor, IP, escaneo, formato y,
en caso de éxito, tamaño. `report_prepared` indica que la respuesta está lista,
no que el navegador haya recibido todos los bytes. Define la retención de logs
en la plataforma y protege su acceso.

Para inventariar sin borrar rutas heredadas registradas en la base de datos,
ejecuta en la instancia que generó los reportes:

```bash
docker compose exec web flask inventory-legacy-reports --root /tmp
```

Cada línea JSON incluye la ruta y un estado: `present`, `missing`,
`outside_root`, `not_regular_file` o `error`. Las rutas se clasifican por su
destino resuelto; los destinos fuera de la raíz se marcan como tales, sin leer
su contenido ni modificar archivos. La salida puede contener rutas sensibles:
no la publiques. `missing` solo describe el sistema
de archivos de esa instancia; otros contenedores pueden tener archivos
distintos. No se buscan archivos sin metadata, ni se borra nada. Antes de
cualquier limpieza, revisa el inventario y acuerda una política de retención.
Los 90 días considerados para la vista previa son una referencia de revisión,
no una autorización ni una política de eliminación.

## Funcionalidades

### Dashboard (`/dashboard/`)

- Cards de severidad (Critical, High, Medium, Low)
- Indicador de tendencia (comparación con scan anterior)
- Estadísticas de librerías escaneadas
- Tabla de escaneos recientes (últimos 10)

### Escaneos (`/scans/`)

Tres modos de escaneo disponibles:

1. **Single Package** — Requiere versión exacta: `django==3.0.0` en el primer campo o `django` y `3.0.0` por separado.
2. **Requirements File** — Pega contenido de requirements.txt
3. **Lambda Layer** — Sube un ZIP de AWS Lambda Layer

Requirements, Lambda Layers y la API de creación consultan OSV; el escaneo
individual consulta OSV, NVD y Snyk. Se rechazan archivos con líneas no
admitidas antes de iniciar el escaneo. Las fuentes fallidas producen estado
`partial` o `failed`, nunca un resultado limpio; los registros históricos sin
cobertura aparecen como `unverified`. Después de actualizar, aplica las
migraciones con `flask --app 'web:create_app()' db upgrade`.
Los resultados de NVD no comprueban todavía si la versión está afectada y la
cobertura del HTML público de Snyk no es verificable: los escaneos individuales
quedan `partial` por estas limitaciones, incluso si ambas fuentes responden.

### Comparación de versiones

Analistas y administradores pueden comparar dos versiones exactas o analizar
hasta cinco versiones estables recientes de PyPI desde **Compare versions**.
También se puede abrir el comparador desde un paquete con hallazgos. La
comparación consulta OSV para ambas versiones y señala los identificadores
compartidos, nuevos y no reportados; no deduplica aliases entre avisos.
Si alguna consulta es incompleta, las diferencias son indeterminadas y no se
recomienda una candidata. Los resultados pueden provenir de la caché de 24
horas; una recomendación solo minimiza los hallazgos OSV entre las versiones
muestreadas y no garantiza seguridad, compatibilidad ni cobertura transitiva.
La búsqueda de candidatas consulta PyPI y envía el nombre del paquete.

### AWS Inspector

Analistas y administradores pueden consultar los últimos hallazgos activos y
la cobertura de la cuenta y región configuradas. El botón de sincronización
encola una ejecución; un worker independiente también ejecuta una cada 24
horas. Los datos se comparten entre analistas de esa instalación. La ausencia
de hallazgos no confirma que todos los recursos estén cubiertos por Inspector.
Consulta [la configuración de AWS y sus permisos](docker.md#aws-inspector-opcional).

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
- **Dependencias declaradas**: el botón "Dependencies" muestra declaraciones y procedencia; no resuelve versiones ni inicia escaneos de ellas.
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
| `POST /auth/logout` | Logout con token CSRF | auth |
| `GET /dashboard/` | Dashboard | viewer |
| `GET /scans/` | Historial + nuevo escaneo | viewer |
| `GET /scans/<id>` | Detalle de escaneo | viewer |
| `GET /scans/dependencies/<pkg>?version=<version>` | Dependencias declaradas y procedencia | viewer |
| `GET /admin/settings` | Configuración AI | admin |

### Endpoints de Escaneo (HTMX/JSON)

| Ruta | Descripción | Rol |
|------|-------------|-----|
| `POST /scans/single` | Escaneo de paquete individual | analyst |
| `POST /scans/requirements` | Escaneo de requirements.txt | analyst |
| `POST /scans/lambda-layer` | Upload y escaneo de Lambda Layer | analyst |

La consulta de dependencias requiere una versión exacta. La respuesta incluye
la versión solicitada y la efectiva, el origen del artefacto y su SHA-256 cuando
pip lo proporciona. Solo se muestra el origen, sin credenciales, ruta ni
parámetros; el portal no guarda estos datos como historial. El CLI permite
guardarlos con `--dependency-report ARCHIVO`. Las dependencias son
declaraciones, pueden incluir extras o condiciones y no tienen versiones
resueltas. Para escanear una dependencia se debe indicar una versión exacta.
Una entrada inválida devuelve 400 y un fallo de resolución devuelve 502, no una
lista vacía. Resolver paquetes puede ejecutar código de construcción: configura
fuentes confiables y aislamiento apropiado.

### Endpoints AI

| Ruta | Descripción | Rol |
|------|-------------|-----|
| `GET /ai/status` | Check si AI está disponible | auth |
| `POST /ai/analyze/library` | Análisis AI de un paquete | analyst/admin, autorización externa explícita |
| `POST /ai/analyze/report` | Análisis AI del reporte completo | analyst/admin, autorización externa explícita |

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
AI_EXTERNAL_ANALYSIS_ENABLED=false
AI_PROVIDER=
OPENAI_API_KEY=
GEMINI_API_KEY=
ANTHROPIC_API_KEY=

# Admin seed: proporcionar valores únicos de forma segura en el primer arranque
ADMIN_USERNAME=
ADMIN_PASSWORD=
ADMIN_EMAIL=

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
| AI no disponible | El administrador debe habilitar `AI_EXTERNAL_ANALYSIS_ENABLED=true` y configurar proveedor y credenciales. |
| Account locked | Esperar 15 min o reiniciar el container (se limpia con migration) |
| Lambda Layer sin paquetes | Verificar que el ZIP contiene `python/lib/python3.x/site-packages/` |

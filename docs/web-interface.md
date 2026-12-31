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

La contraseña se solicita dos veces sin mostrarla. La rotación invalida las
sesiones del administrador y revoca sus claves API. La aplicación antigua
`web/app.py` está deshabilitada; la base SQLite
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
| `workspace_owner` | Crear proyectos y administrar sus membresías |
| `admin` | Administrar la plataforma; el acceso a proyectos requiere membresía |

El administrador global puede activar o desactivar el autorregistro en
**Settings → Public registration**. Por compatibilidad está habilitado hasta
que se cambie; la configuración persiste en la base de datos. Al desactivarlo
se oculta el enlace y se rechazan tanto GET como POST de `/auth/register`.
Las cuentas existentes pueden iniciar sesión y los propietarios siguen pudiendo
crear miembros desde sus proyectos. Si el valor almacenado no se puede leer,
el registro se bloquea, se registra el error y el administrador puede guardar
un valor nuevo desde Settings. La sesión web también es necesaria para API Docs
y `/api/spec`, aunque los endpoints de API protegidos siguen requiriendo Bearer.

Los escaneos de un proyecto y sus reportes solo son visibles para sus miembros;
esto también aplica a administradores. Los escaneos anteriores sin proyecto solo
son visibles para su propietario. Las claves API están vinculadas a un proyecto
y requieren membresía vigente y permisos suficientes. Las solicitudes a
escaneos inexistentes o fuera de ese ámbito devuelven 404.

Para administrar miembros, transferir o eliminar un proyecto, se requieren
tanto la membresía `owner` como el rol global `workspace_owner` o `admin`.
Si se degrada el rol global de un propietario, conserva su propiedad, pero no
puede administrarla hasta que un administrador restaure su rol. Al agregar un
usuario existente, su rol global no cambia: un usuario global `viewer` no puede
agregarse como analista hasta que un administrador actualice su rol global.

### Seguimiento de vulnerabilidades

En el detalle de un escaneo, **Observed since** enlaza a una observación
anterior del mismo aviso, paquete, ecosistema y fuente en el proyecto. Compara
hasta los 100 escaneos anteriores y detiene la secuencia al no encontrar el
aviso en un escaneo comparable o cuando no se puede evaluar su cobertura.
Las versiones pueden cambiar; no se reconcilian alias entre proveedores. El
recordatorio no demuestra exposición continua entre escaneos ni reparación.

En un escaneo de proyecto, **Track finding** agrega un aviso individual a
**Tracked findings**. Se sigue el identificador exacto, la fuente y la versión
de paquete; los alias CVE/GHSA entre fuentes no se reconcilian. Un miembro
analista o propietario con rol global suficiente puede agregar o detener el
seguimiento; detenerlo conserva los escaneos ya creados.

El propietario puede activar verificaciones periódicas por proyecto: entre 1 y
720 horas (24 sugeridas). Está desactivado inicialmente. Al activar, los avisos
nuevos son elegibles de inmediato; se requiere PostgreSQL y el servicio
`scan-worker` del perfil `scans`. La cola y verificaciones activas pueden
retrasar la siguiente ejecución; desactivar no cancela trabajos encolados.
Cada consulta envía nombre y versión de paquete a su fuente seleccionada y
evita las cachés de OSV y Snyk. Los proveedores pueden requerir credenciales
configuradas en el worker.

PyPI admite OSV, NVD y Snyk; Composer solo admite versiones numéricas en OSV.
NVD produce candidatos de aplicabilidad no confirmada y Snyk público tiene
cobertura parcial. Una consulta fallida o parcial no cierra un aviso; incluso
«not observed» en una consulta completa no confirma reparación. El panel
compara la severidad y CVSS observados con la observación anterior, sin inferir
alcance en el código del proyecto.

La [base pública de Snyk](https://security.snyk.io/package/pip/urllib3) permite
consultar avisos desde el navegador, pero el HTML no es una API estable y el
extractor actual puede omitir avisos o identificar alguno como `N/A`. Según la
[documentación de autenticación de Snyk](https://docs.snyk.io/developer-tools/snyk-api/authentication-for-api),
su API requiere plan Enterprise y token autorizado; los tokens de Free y Team
sirven para CLI, IDE y CI/CD, no para la API. Snyk documenta pruebas de SBOM
para PyPI y Composer en su [API REST beta](https://docs.snyk.io/developer-tools/snyk-api/using-specific-snyk-apis/sbom-apis/rest-api-endpoint-test-an-sbom-document-for-vulnerabilities);
esa integración aún no está implementada aquí.

### Administración global de usuarios

En **Users**, el administrador global puede buscar, crear y editar cuentas,
cambiar contraseñas, desactivar cuentas o reactivarlas y limpiar bloqueos por
intentos fallidos. Los roles de plataforma no conceden membresía a proyectos.
La desactivación conserva proyectos y escaneos; no elimina físicamente al
usuario. No se permite desactivar la propia cuenta ni quitarse el rol de
administrador. Al desactivar una cuenta o actualizar su contraseña se invalidan
sus sesiones web y se revocan sus claves API; reactivarla no recupera las
claves. Las solicitudes que ya estaban procesándose pueden terminar.

La página de cada usuario muestra eventos seleccionados de autenticación,
administración, proyectos, escaneos, reportes y otras operaciones registradas,
desde la instalación de esta función. El registro no guarda contraseñas,
claves ni cuerpos de solicitudes y no incluye todas las lecturas o eventos
anteriores. Está almacenado en la base de datos, no es inmutable ni tiene
retención automática; definir respaldo, acceso y retención antes de producción.
Los cambios y su auditoría se confirman por separado, por lo que un fallo al
registrar el evento puede ocurrir después de completar la operación.

### Seguridad

- Contraseñas: bcrypt hash, mínimo 12 chars con mayúscula, número y especial
- Bloqueo de cuenta: 5 intentos fallidos → lockout 15 minutos; al vencer,
  el siguiente intento fallido inicia un nuevo conteo. Las respuestas de login
  no distinguen cuentas bloqueadas de credenciales incorrectas.
- Rate limiting: 200 req/hora por defecto y 10 solicitudes por minuto al login
  por dirección IP. Redis debe estar disponible y compartirse entre instancias.
- Sesiones autenticadas: JWT con vencimiento absoluto de 15 minutos desde el
  inicio de sesión; la actividad no renueva el plazo. Al vencer se solicita
  iniciar sesión nuevamente.
- CSRF: formularios y solicitudes con sesión requieren un token; el cierre de sesión usa POST.

El JWT de sesión se envía en una cookie `HttpOnly` y `SameSite=Lax`, además de
`Secure` en producción. No se guarda en `localStorage` ni en `sessionStorage`.
Una cookie firmada separada de Flask mantiene datos de interfaz y CSRF; por sí
sola no autentica. El contenido de estas cookies no está cifrado. Un indicador
sin credenciales permite mostrar el aviso de sesión expirada. Cada inicio de
sesión tiene un registro en Redis con vencimiento fijo: cerrar sesión revoca
ese registro, incluso para copias de ambas cookies, sin cerrar las demás
sesiones del usuario. Las sesiones anteriores a JWT deberán iniciar sesión de
nuevo. No existe una interfaz para listar o revocar otras sesiones; las claves
API se gestionan por separado y Swagger las mantiene solo en memoria.
Rotar `SECRET_KEY` invalida todas las sesiones.

Redis debe estar disponible para autenticar sesiones web y compartirse entre
las instancias del portal. Si se pierden sus registros (por ejemplo, al vaciar
la base o al reiniciar un Redis sin persistencia), las sesiones afectadas se
cierran. Si Redis falla, no se acepta la sesión y se registra el error. El
registro no se renueva con la actividad.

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
- Indicador de tendencia (actualmente no disponible)
- Estadísticas de librerías escaneadas
- Tabla de escaneos recientes (últimos 10) con su proyecto o marca de legado

Las métricas corresponden al último escaneo con estado almacenado `completed`,
no a la suma de proyectos. Si su cobertura no está disponible se marca como
`unverified`; si el escaneo más reciente no está completo, se advierte que
las métricas pueden corresponder a uno anterior.

### Proyectos (`/projects/`)

El listado permite buscar por nombre entre proyectos con membresía y muestra
hasta 12 por página. La búsqueda trata `%` y `_` como caracteres literales.
Cada proyecto muestra sus escaneos e importaciones CLI, paginados de diez en
diez. Los escaneos anteriores sin proyecto permanecen fuera de estas listas.
El propietario puede registrar una descripción y una criticidad manual
(`critical`, `high`, `medium`, `low`); los proyectos existentes permanecen sin
clasificar hasta que se indique. La criticidad representa el contexto del
proyecto y no se calcula automáticamente a partir de sus vulnerabilidades.
En pantallas amplias, la administración de miembros y claves aparece a la
izquierda de los escaneos. Cada usuario puede revisar sus propias claves,
permisos, vencimiento y último uso, o revocarlas; su valor solo se muestra al
crearlas. Para importar escaneos desde el CLI se necesita una clave de lectura
y escritura.

### Escaneos (`/scans/`)

El historial identifica el proyecto de cada escaneo. El detalle muestra hasta
20 hallazgos por página agrupados por paquete. La cobertura y los paquetes
sin hallazgos también tienen paginación independiente de 20 entradas. Los
reportes descargables y la respuesta JSON siguen incluyendo todos los hallazgos.
El detalle permite filtrar hallazgos por severidad y por límites de CVSS;
los registros sin puntuación no coinciden con un intervalo numérico. El
contexto procede de los detalles proporcionados por la fuente y no demuestra
que el código vulnerable sea utilizado o explotable en el proyecto.
La consulta de dependencias muestra restricciones declaradas por PyPI, no
versiones instaladas. Para analizar versiones reales es necesario aportar un
inventario o archivo de dependencias fijadas del proyecto.

**Inventory dependency tree** muestra relaciones y versiones suministradas por
`composer.lock` o por SBOM CycloneDX (JSON/XML) y SPDX (JSON/tag-value), junto
con los avisos y la cobertura del mismo escaneo. Solo se conservan nombres de
requisitos Composer, no restricciones, URLs ni metadatos de repositorios. Los
requisitos de plataforma se omiten; nombres sin componente correspondiente se
marcan como no resueltos. Una relación Composer declarada no demuestra qué
proveedor virtual seleccionó el solver, y un SBOM puede estar incompleto.
Los archivos `requirements.txt` son inventarios planos: no se inventan sus
relaciones. Los inventarios y escaneos guardados anteriormente no conservan
estas relaciones; es necesario cargarlos o escanearlos nuevamente. El árbol
limita ciclos, profundidad y nodos para evitar expansiones ilimitadas.
El historial se puede filtrar por proyecto accesible y estado almacenado; el
filtro `completed` incluye escaneos históricos mostrados como `unverified`
cuando no tienen cobertura. Los formularios muestran progreso y evitan envíos
repetidos mientras la solicitud está en curso. Ante un error de red o del
servidor, revisar el historial antes de reintentar: la operación podría haber
comenzado aunque no se haya recibido su respuesta.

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

Requiere una clave API creada en el proyecto desde **Projects**.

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
| `GET /scans/<id>/compare` | Comparación histórica con el escaneo anterior compatible | viewer del proyecto |
| `POST /scans/dependencies/<pkg>?version=<version>&scan_id=<id>` | Dependencias declaradas y procedencia | analyst/owner del proyecto |
| `GET /admin/settings` | Configuración AI | admin |

### Comparación histórica

Desde el detalle de un escaneo asociado a un proyecto se busca el escaneo
anterior visible más reciente del mismo proyecto que tenga exactamente los
mismos nombres de paquetes Python normalizados y fuentes por paquete. Las
versiones pueden cambiar. Se requiere un inventario de paquetes con versiones
exactas y cobertura por fuente verificable; los escaneos heredados sin proyecto
o alcance verificable no se comparan.

Los hallazgos se identifican por paquete, fuente e ID de asesoría: no se
fusionan alias entre proveedores. Si falta cobertura o identidad de un hallazgo,
las diferencias unilaterales se muestran como indeterminadas. «No observado»
no demuestra que la vulnerabilidad se haya corregido. Coincidir en paquetes y
fuentes no demuestra que la rama, el entorno o el alcance real sean idénticos.
La comparación de versiones de un paquete es independiente de esta función.

### Endpoints de Escaneo (HTMX/JSON)

| Ruta | Descripción | Rol |
|------|-------------|-----|
| `POST /scans/single` | Escaneo de paquete individual | analyst |
| `POST /scans/requirements` | Escaneo de requirements.txt | analyst |
| `POST /scans/lambda-layer` | Upload y escaneo de Lambda Layer | analyst |

La consulta de dependencias requiere una versión exacta y lee metadatos de
versión publicados por PyPI, sin ejecutar pip ni descargar artefactos. No
admite índices privados; los metadatos pueden diferir entre artefactos y no
son una resolución transitiva. La respuesta incluye `artifact: null` y un
objeto `metadata` con nombre, versión y origen. Las declaraciones pueden
incluir extras o condiciones; `requirements_available=false` indica que PyPI
no proporcionó declaraciones y la lista puede estar incompleta. Para escanear una dependencia se debe indicar
una versión exacta. Una entrada inválida devuelve 400 y un fallo de consulta
devuelve 502, no una lista vacía. La resolución de pip del CLI es independiente
y requiere `--allow-unsafe-build`, pues puede ejecutar código de paquetes.

### Inventarios SBOM por proyecto

En **Projects → proyecto → SBOM inventories**, el propietario o un analista
puede elegir la serialización y subir un archivo de hasta 2 MiB y 500 entradas:

- CycloneDX 1.4–1.6 en JSON o XML.
- SPDX 2.2–2.3 en JSON o tag-value.

Se guarda el inventario extraído, sus estados y un resumen, pero no el archivo
original. Los miembros del proyecto pueden ver el inventario; un propietario
o analista puede iniciar un escaneo desde su detalle. El resultado queda
asociado tanto al proyecto como al inventario y aparece en los escaneos del
proyecto. La cola se usa si está habilitada.

Solo se analizan con OSV los paquetes identificados inequívocamente mediante
un PURL `pkg:pypi/...` o `pkg:composer/vendor/package@version` y una versión exacta.
Los componentes Composer de un SBOM se registran con ámbito `unknown`, pues
estos formatos no identifican necesariamente producción o desarrollo. Los componentes sin PURL, de
otros ecosistemas, con identidad contradictoria, calificadores o múltiples
versiones de un mismo paquete se muestran como no analizables. Si hay entradas
omitidas, un escaneo exitoso se marca **partial**; si ningún proveedor produce
resultados utilizables, se marca **failed**. Un inventario sin paquetes
analizables no permite iniciar un escaneo.

La importación extrae campos acotados, no valida todo el esquema ni verifica
firmas o la integridad/exhaustividad del SBOM. La cobertura solo describe los
componentes recibidos y las fuentes consultadas. Los nuevos reportes CycloneDX
y SPDX generados por el CLI incluyen PURL para paquetes Python y Composer identificados;
reportes anteriores sin PURL pueden quedar sin componentes analizables.

En **Scans → Composer** puede subirse `composer.lock` (máximo 2 MiB y 500
paquetes) a cualquier proyecto autorizado, incluso si ya tiene escaneos Python.
Se separan `production` y `development`; `composer.json` sin lock no se admite.
No se ejecuta Composer y se conservan nombres, versiones, ámbitos y nombres de
requisitos entre paquetes, no restricciones, URLs ni metadatos de repositorios. Las ramas y versiones no verificables se
marcan omitidas. La consulta OSV Packagist envía nombres y versiones y no
demuestra cobertura de paquetes privados o repositorios alternativos.
La comparación histórica detallada y la comparación de versiones siguen
limitadas a Python; los recordatorios y el árbol de inventario también admiten Composer.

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
# Inyectar la contraseña única de PostgreSQL de forma segura.
POSTGRES_PASSWORD=<inyectar-de-forma-segura>
# Compose construye DATABASE_URL con esa contraseña; usa caracteres compatibles con URL.

# Cache
REDIS_URL=redis://redis:6379/0

# La selección del proveedor se realiza en Settings; sin selección está desactivado.
AI_EXTERNAL_ANALYSIS_ENABLED=false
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
# Browser security requirements and ASVS V3 review

Production users must use a supported, up-to-date browser that enforces HTTPS
certificate validation, HSTS, CSP, `Secure`/`HttpOnly`/`SameSite` cookies,
Subresource Integrity and the same-origin policy. JavaScript and cookies are
needed for the portal's interactive features. The reverse proxy must enforce
HTTPS and redirect or reject HTTP before forwarding traffic; the development
server over HTTP is not suitable for production.

The application does not currently detect browsers lacking these security
features or reliably warn or block them. Administrators must restrict access
to supported browsers and must not proceed after certificate warnings. If a
CDN resource fails SRI validation or is unavailable, the browser blocks it and
the affected interface functionality may not work. The portal does not have
an automatic fallback for this condition.

The ASVS V3 assessment is partial; these requirements are not a certification.

## Removing projects and accounts

Only a project's owner can transfer it to an existing, active project member
with the workspace owner or administrator platform role. Transferring
ownership changes the old owner's project role to analyst.

The owner may permanently delete a project and its scans, findings, SBOMs,
memberships, project keys and AWS grants. Cancel or finish active scans first.
Deletion is refused if the project references legacy report files; an
administrator must handle those files separately before deleting it. Historical
audit entries and shared AWS account connections are retained. The deletion
cannot be undone; maintain backups independently.

A global administrator may remove another user only after transferring or
deleting projects they own. Removal revokes sessions and API keys, removes
memberships and hides the account from the directory, while preserving its
identity, scan references and activity history. Its username and email remain
reserved. The account cannot be reactivated through the portal; this is not
anonymization or erasure of personal data.

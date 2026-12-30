# Deuda técnica y evolución de VulnThree-Scan

Fecha de revisión: 2026-12-29. Estado inicial: **pendiente**, salvo que se indique avance.

## Objetivo del producto

VulnThree pretende identificar vulnerabilidades y licencias en paquetes Python y sus dependencias, consultar distintas fuentes y producir reportes utilizables desde CLI, portal web y CI/CD. También contempla árboles de dependencias, Lambda Layers y análisis asistido por IA.

Su valor principal debe ser la **confianza en el resultado**, no el número de integraciones: identificar exactamente qué versiones se analizaron, qué fuentes respondieron, qué entradas se omitieron y cuándo un análisis está incompleto. Un resultado sin hallazgos solo debe presentarse como tal después de un análisis completo y verificable.

**Alcance de producto por acordar:** uso personal frente a despliegue multiusuario/multiorganización; formatos de entrada realmente soportados; política de bloqueo de CI; y si las fuentes distintas de OSV son obligatorias o complementarias. Las propuestas siguientes no presuponen que ya existan esas garantías.

## Alcance y método de la revisión

Se inventariaron los archivos versionados y se revisaron la arquitectura y los flujos principales del escáner, CLI, portal, API, autenticación, reportes, configuración, contenedores, CI y pruebas. Se hicieron reproducciones locales sin consultar bases de vulnerabilidades; también se consultaron diagnósticos de Pylance. **No se inspeccionó exhaustivamente cada línea ni se realizó pentesting, análisis de dependencias en línea, validación de estándares con herramientas externas o despliegue integral.** Por tanto, este documento no garantiza que estén todos los defectos.

Prioridades: **P0** = afecta la seguridad o la confiabilidad fundamental; **P1** = funcionalidad importante o exposición relevante; **P2** = mantenibilidad, operación o mejora. La prioridad supone un despliegue real del portal y uso de resultados para decisiones de seguridad.

## P0 — Confianza y seguridad

### DT-01. Hallazgos perdidos en CLI y reportes de requirements

- **Avance:** los adaptadores conservan hallazgos y fuente en consola, JSON, SARIF, JUnit y push para paquetes individuales, requirements y dependencias resueltas; se añadieron pruebas de regresión. Los candidatos NVD conservan su procedencia y siguen sin estar verificados para la versión (DT-10).
- **Evidencia:** [`scan_from_requirements`](core/scanner.py#L200) devuelve resultados planos con `vulnerabilities`; [`mostrar_resultados_detallados`](core/multi_db_formatter.py#L58) y [`_build_scan_data_for_reports`](cli/main.py#L170) esperan `sources`. El CLI conecta ambas estructuras en [`main`](cli/main.py#L542).
- **Impacto:** un paquete con vulnerabilidades puede aparecer como «sin vulnerabilidades»; SARIF/JUnit y el envío al portal pueden omitir hallazgos. El texto de salida menciona OSV incluso cuando el resultado agregado proviene de varias fuentes.
- **Reproducción:** con OSV simulado devolviendo `TEST-1`, el escáner devolvió el hallazgo, la tabla informó ausencia de vulnerabilidades y el generador de datos CI produjo cero resultados.
- **Trabajo y aceptación:** establecer un modelo canónico con adaptadores explícitos para cada entrada; probar que el mismo hallazgo y su fuente llegan sin pérdida a consola, JSON, SARIF, JUnit y push, tanto desde `-sl` como desde `-sr` y dependencias resueltas.

### DT-02. Errores de proveedor y entradas no analizadas se convierten en éxito

- **Avance:** se registra cobertura por paquete y fuente y se propaga `completed`, `partial`, `failed` o `unverified` al portal, API, reportes y CLI. Una fuente fallida o no verificable no se presenta como limpia; SARIF y JUnit advierten sobre ejecución incompleta y la CLI devuelve un código distinto de cero. NVD y Snyk público se marcan parciales por DT-10 y DT-13; una respuesta OSV paginada o malformada también se señala como incompleta.
- **Límites:** la cobertura de push es declarada por el cliente, no verificada por el servidor; un éxito de OSV tampoco garantiza exhaustividad. Los escaneos históricos sin cobertura se muestran como `unverified`; timeouts y caché continúan en DT-11 y DT-12.
- **Evidencia:** [`_store_scan_results`](web/scans/tasks.py#L174) ignora fuentes con `error`; [`execute_single_scan`](web/scans/tasks.py#L88) y [`execute_requirements_scan`](web/scans/tasks.py#L121) marcan el análisis `completed`. [`mostrar_resultados_detallados`](core/multi_db_formatter.py#L58) también descarta errores. [`generate_sarif_report`](web/reports/sarif_generator.py#L108) establece `executionSuccessful` a `True` sin consultar el estado.
- **Impacto:** una caída parcial o total puede ser interpretada como ausencia de vulnerabilidades y persistirse o exportarse como éxito.
- **Trabajo y aceptación:** modelar por paquete y fuente `success`, `partial`, `failed`, `skipped`, error y fecha; propagar el estado a UI, API, reportes y salida CLI. Probar caídas de una y de todas las fuentes; un análisis incompleto nunca debe representarse como limpio ni como ejecución satisfactoria en SARIF.

### DT-03. Formato requirements aceptado y cobertura real no coinciden

- **Avance:** se eligió rechazar el archivo completo si cualquier línea no es compatible. El parser compartido acepta versiones exactas PEP 440 y comentarios, e informa números de línea para rangos, marcadores, extras, URL, opciones pip, duplicados y entradas vacías. CLI, web, API, Lambda y resolución de dependencias validan antes de analizar; no implica resolución transitiva automática.
- **Evidencia:** el parser de [`core/scanner.py`](core/scanner.py#L222) solo acepta una expresión reducida `nombre==versión`; las demás líneas se omiten. [`validate_requirements_content`](web/security.py#L107) elimina silenciosamente líneas con `;`, utilizado también por marcadores de entorno. La API ofrece incluso nombres sin versión en [`create_scan`](web/api/routes.py#L65).
- **Impacto:** rangos, marcadores, extras, opciones y otras entradas pueden desaparecer del análisis sin que el resultado indique cobertura incompleta; tampoco se resuelven automáticamente dependencias transitivas.
- **Reproducción:** un archivo con `flask==2.2.5`, `requests>=2` y `black==24.0; python_version>="3.10"` devolvió únicamente Flask.
- **Trabajo y aceptación:** definir contractualmente si se admite solo un lock/requirements fijado o una gramática más amplia; analizar con un parser adecuado y rechazar o informar cada línea no soportada, con número y motivo. Probar marcadores, extras, rangos, comentarios, duplicados y 0 paquetes. No ejecutar ciegamente directivas de entrada.

### DT-04. Permisos de tokens no se aplican

- **Avance:** las rutas Bearer exigen `read` o `write` según la operación y comprueban también el rol del titular. El permiso `admin` incluye lectura y escritura, sin habilitar rutas administrativas Bearer. Tokens inválidos/caducados devuelven 401 y permisos o roles insuficientes 403. La matriz de permisos, rol, caducidad y revocación se verificó con pruebas en Docker y SQLite.
- **Evidencia histórica:** `APIToken.permissions` admitía `read`, `write`, `admin`, pero el decorador solo validaba identidad y expiración. Las tres rutas POST aceptaban un token de lectura; se reprodujo antes de la corrección.
- **Impacto histórico:** un token anunciado como de lectura podía crear escaneos o enviar resultados.
- **Trabajo y aceptación:** definir permisos y autorización por operación, comprobar también el rol/estado del titular y devolver 403 para permisos insuficientes. Cubrir matriz read/write/admin y revocación con pruebas de API.

### DT-05. Falta protección CSRF efectiva en el portal

- **Avance:** Flask-WTF protege los cambios de estado de sesión; formularios y HTMX envían token, y logout requiere POST. Solo se exime el blueprint de API v1, que usa Bearer y no acepta sesión como autenticación. Se verificaron los flujos con pruebas en Docker y SQLite y con peticiones HTTP a una instancia aislada con PostgreSQL; falta validar el despliegue HTTPS/proxy de producción.
- **Evidencia histórica:** login y administración operaban con sesión sin validación CSRF, pese a la configuración `WTF_CSRF_ENABLED` de pruebas.
- **Impacto histórico:** peticiones de cambio de estado autenticadas podían carecer de protección CSRF; `SameSite=Lax` es una defensa parcial, no sustituye un mecanismo explícito.
- **Trabajo y aceptación:** aplicar tokens CSRF a formularios y solicitudes HTMX basadas en cookies; separar claramente la API bearer sin cookies. Rechazar peticiones sin token o con token incorrecto y probar login, configuración y gestión de tokens.

### DT-06. Credenciales administrativas conocidas por defecto

- **Avance 2026-12-29:** implementado el bootstrap sin contraseña predeterminada, detección de las dos contraseñas antiguas conocidas y comando interactivo de rotación. Verificado con Docker, PostgreSQL y Redis aislados: migraciones, rechazo de credenciales ausentes y predeterminadas, primer arranque, reinicio y rotación. La rotación no revoca sesiones ni tokens.
- **Evidencia histórica:** Compose, `seed-admin` y la documentación proporcionaban una contraseña conocida y el entrypoint solo advertía. El [bootstrap actual](web/__init__.py#L73) exige credenciales y bloquea contraseñas predeterminadas conocidas.
- **Impacto:** un despliegue accesible que conserve los valores por defecto tiene una cuenta privilegiada con credenciales conocidas.
- **Trabajo y aceptación:** exigir credenciales iniciales únicas mediante configuración segura o proceso interactivo de bootstrap, fallar en producción ante valores ausentes/conocidos y documentar rotación. Probar primer arranque, reinicios y rechazo de valores por defecto.

### DT-07. Autorización y aislamiento de escaneos sin política explícita

- **Avance 2026-12-29:** se acordó visibilidad privada por usuario y acceso global de administradores. Se aplica a dashboard, historial, comparación, API, reportes e IA mediante [`Scan.visible_to`](web/models/scan.py); los registros sin propietario solo son visibles para administradores. Verificado con PostgreSQL y Redis en Docker, mediante cliente Flask y una comprobación HTTP de salud. La aplicación de permisos de tokens sigue pendiente en DT-04.
- **Evidencia histórica:** historial, detalle, API, reportes e IA realizaban consultas globales sin filtrar por titular; se reprodujo el acceso cruzado antes del cambio.
- **Impacto histórico:** un usuario o token con acceso a estas rutas podía acceder a información de otros usuarios.
- **Trabajo y aceptación:** decidir y documentar el modelo de ámbito compartido, por usuario u organización; aplicar una política central a listado, detalle, comparación, IA y reportes. Pruebas entre dos usuarios/ámbitos y administrador, incluyendo IDs inexistentes.

### DT-08. Aplicación web antigua, rota e insegura todavía recomendada

- **Avance 2026-12-29:** la entrada antigua está deshabilitada y la documentación dirige al portal actual. La base SQLite antigua no se migra automáticamente. Se construyó la imagen y se verificó el arranque del portal con una base PostgreSQL nueva y Redis aislado.
- **Evidencia histórica:** el README recomendaba la aplicación antigua y un inicializador no versionado; aquella aplicación usaba una clave fija, endpoints sin autenticación y `debug=True`. La [entrada antigua](web/app.py) ahora rechaza su ejecución; la base antigua sigue presente ([`web/db.py`](web/db.py#L23)).
- **Impacto:** la ruta documentada no arranca como está; mantener una segunda aplicación puede inducir a exponer una superficie con controles inferiores si se repara o reutiliza.
- **Trabajo y aceptación:** retirar o aislar y desaconsejar explícitamente la aplicación antigua; migrar datos solo mediante un proceso seguro y documentado si se requieren. La documentación y los comandos deben apuntar a la fábrica actual y probarse desde una instalación limpia.

## P1 — Corrección y cobertura

### DT-09. El escaneo individual sin versión puede terminar vacío y «completado»

- **Avance:** web, API y CLI exigen una versión exacta antes de iniciar el escaneo. Las pruebas verifican el rechazo, el código de error y que la API no cree un registro incompleto.
- **Evidencia:** la ruta web acepta versión opcional ([`web/scans/routes.py`](web/scans/routes.py#L29)), pero [`scan_multiple_libraries`](core/vulnerability_scanner.py#L32) rechaza identificadores sin `==`; [`execute_single_scan`](web/scans/tasks.py#L88) completa igualmente el registro y fija `total_packages = 1`.
- **Reproducción:** `.venv/bin/python cli/main.py -sl flask` muestra advertencia y termina con código `0` sin escanear.
- **Aceptación:** exigir versión exacta con error explícito o resolverla deliberadamente con procedencia y fecha; no marcar completado un paquete omitido. Probar web, API y CLI.

### DT-10. NVD no demuestra que un CVE afecte la versión solicitada

- **Avance:** la búsqueda descarta asignaciones CPE ambiguas y conserva candidatos con evidencia de límites de versión inclusivos/exclusivos cuando es interpretable. Los resultados se identifican como no verificados y la cobertura sigue parcial: ni el nombre del CPE demuestra la identidad PyPI ni un rango aislado evalúa toda la expresión lógica NVD. La búsqueda se limita a 100 resultados y advierte si se trunca.
- **Evidencia histórica:** el mapeador seleccionaba el primer CPE; el escáner no evaluaba rangos de versión.
- **Impacto:** posibles falsos positivos y negativos, asignación a otro producto y pérdida de confianza en la priorización.
- **Aceptación:** identificar producto/ecosistema y evaluar configuraciones y límites de versión; si la correspondencia no puede probarse, mostrar resultado como candidato/no verificado. Crear fixtures con productos homónimos, versiones afectadas/no afectadas y rangos límite.

### DT-11. Caché persistente sin caducidad ni aislamiento de errores

- **Avance:** la caché usa un TTL de 24 horas y SQLite transaccional con límite LRU; no guarda errores ni respuestas parciales. NVD y la API autenticada Snyk no se almacenan en caché. Los archivos JSON históricos se dejan intactos, pero ya no se leen. Se probaron expiración, recuperación, concurrencia entre procesos y desalojo.
- **Evidencia histórica:** la caché persistía respuestas y errores sin TTL y reescribía el archivo completo sin protección concurrente.
- **Impacto:** datos de vulnerabilidades y errores transitorios pueden permanecer indefinidamente; procesos concurrentes pueden sobrescribir o corromper el estado.
- **Aceptación:** TTL explícito por fuente y tipo de resultado, invalidación, escritura atómica y concurrencia segura; no persistir errores transitorios como hallazgos definitivos. Probar expiración, recuperación y procesos concurrentes.

### DT-12. Red sin límites ni tratamiento uniforme de fallos

- **Avance:** consultas OSV, NVD y Snyk tienen timeouts de conexión/lectura y hasta dos reintentos limitados para fallos transitorios; un `Retry-After` largo devuelve el error sin esperar indefinidamente. Los procesos locales coordinan límites NVD y Snyk mediante SQLite. El push tiene timeout y no se reintenta automáticamente para evitar duplicados.
- **Límites:** el limitador local no coordina contenedores o máquinas con sistemas de archivos distintos; los límites de lectura no son un plazo total absoluto y otras integraciones requieren revisión. Los escaneos web todavía son síncronos (DT-18).
- **Evidencia histórica:** las consultas de proveedores y el push carecían de límites uniformes.
- **Impacto:** los escaneos síncronos pueden bloquear workers y dejar estados incompletos; la severidad de la interrupción crece con múltiples paquetes.
- **Aceptación:** timeouts de conexión/lectura, reintentos limitados con backoff solo para errores transitorios, límites de tasa por proveedor y estados parciales. Probar timeout, 429 y recuperación sin acceso real a red.

### DT-13. Integraciones Snyk y formatos de severidad frágiles

- **Avance:** se usa el [contrato documentado de Snyk v1 para pip](https://docs.snyk.io/developer-tools/snyk-api/reference/test-v1/pip_test-for-issues-in-a-public-package-by-name-and-version), con validación de estructura e identidad paquete/versión. Los hallazgos no atribuibles producen cobertura parcial. Los vectores CVSS OSV se conservan y se calcula su puntuación con `cvss`.
- **Límites:** la API Snyk v1 está prevista para retirada y no se probó con credenciales reales; el HTML público sigue siendo frágil y parcial. La ausencia de una puntuación válida se muestra como desconocida.
- **Evidencia histórica:** se usaba una URL de ejemplo no validada y las severidades OSV se concatenaban como texto.
- **Impacto:** cambios en servicios o vectores CVSS pueden dar resultados incompletos o clasificados como `unknown`; la compatibilidad actual de la API Snyk no se verificó en línea.
- **Aceptación:** contratos versionados y fixtures representativos; distinguir respuesta vacía de formato no reconocido; conservar datos originales y normalizar CVSS con implementación adecuada. Verificar los contratos actuales con documentación oficial antes de implementar.

### DT-14. Opciones de salida CLI inconsistentes

- **Avance:** las ramas de escaneo usan una finalización común para mostrar y exportar resultados; el árbol resuelto ya no usa el falso archivo temporal. Se prueban las banderas de formato con archivos reales, la combinación JSON/IA simulada y la salida del árbol resuelto.
- **Evidencia histórica:** `-sl` terminaba antes de procesar las opciones de salida y el árbol resuelto trataba un directorio como archivo.
- **Impacto:** combinaciones anunciadas pueden finalizar sin producir los archivos o análisis solicitados.
- **Aceptación:** centralizar ejecución y exportación tras normalizar resultados; probar cada bandera individual y combinaciones documentadas, comprobando existencia y contenido real de archivos.

### DT-15. Resultados y estados de CI poco fiables

- **Avance:** los reportes reflejan cobertura incompleta, errores de escritura se propagan y SARIF ya no inventa una ruta física. La CLI devuelve 2 ante entrada inválida o cobertura incompleta; `--fail-on` permite devolver 1 para hallazgos por umbral o `all` (incluye severidad desconocida). Sin bandera se conserva el comportamiento anterior para hallazgos.
- **Validación y pendiente:** un reporte SARIF representativo pasó el esquema oficial 2.1.0; falta probar consumidores reales y más variantes. JUnit ahora distingue hallazgos duplicados, incluye un caso de cobertura aun en un escaneo limpio y reemplaza caracteres XML inválidos; ejemplos limpio y parcial pasaron el esquema público Apache Ant de `windyroad/JUnit-Schema`. GitLab CI, artefactos de GitHub Actions y CodeBuild son los destinos elegidos, pero no se probaron en sus servicios reales. Los tiempos cero y el hostname son marcadores, y el timestamp corresponde a la generación del reporte.
- **Evidencia histórica:** CI omitía fallos de fuentes y SARIF inventaba `requirements.txt`.
- **Impacto:** pipelines pueden pasar pese a un análisis incompleto o asociar hallazgos a un archivo que no fue entrada.
- **Aceptación:** definir códigos de salida para error de ejecución y política de hallazgos configurable; generar ubicaciones solo cuando se conozcan, conservar procedencia y validar SARIF/JUnit contra consumidores reales y sus esquemas.

### DT-16. Distribución e intérpretes inconsistentes

- **Avance:** los generadores SARIF/JUnit viven en `core` y no requieren importar el portal; se mantiene Python 3.8 como mínimo. Se ajustó Matplotlib para Python 3.13–3.15 tras reproducir el fallo de instalación en 3.15. Instalaciones limpias y 28 pruebas focalizadas del CLI/comparador pasaron en Docker con cada versión de Python 3.8 a 3.15.
- **Pendiente:** el script local `scripts/test-python-matrix.sh` reproduce la matriz focalizada, pero falta la suite completa en cada intérprete; las pruebas focalizadas ejecutaron el código fuente, además de instalar el paquete, y no certifican todas las funciones del wheel. El portal se verifica por separado en Python 3.11. Setuptools advierte que la declaración de licencia quedará obsoleta; Matplotlib anterior emite advertencias de Pyparsing.
- **Evidencia histórica:** CLI importaba `web` para generar reportes y faltaban dependencias directas del escáner.
- **Impacto:** instalaciones desde wheel y versiones Python anunciadas pueden fallar o diferir de Docker; no se ha validado aquí una matriz completa de versiones.
- **Aceptación:** definir el soporte real, unificar dependencias/extras y distribución de módulos; instalar wheel en entornos limpios y probar CLI, reportes y versiones soportadas. No elevar el mínimo sin decisión explícita.

### DT-17. Procesamiento de ZIP sin límite de descompresión

- **Avance:** ambas rutas validan el archivo y devuelven errores controlados para ZIP inválido. El parser limita el archivo subido a 50 MB, las entradas a 10.000, el tamaño declarado sin comprimir a 100 MB y `requirements.txt` a 50.000 bytes; lee ese archivo por bloques y rechaza contenido cifrado o UTF-8 inválido.
- **Límite:** no se descomprime el resto del archivo ni se verifica el CRC de entradas que no se leen; los límites de tamaño total dependen de la metadata ZIP.
- **Evidencia histórica:** el fallback descomprimía un archivo completo en memoria sin límite y la API solo validaba la extensión.
- **Impacto:** un ZIP pequeño con contenido descomprimido grande puede agotar memoria; también faltan límites de entradas y validación uniforme de archivos dañados.
- **Aceptación:** limitar tamaño descomprimido, cantidad de entradas y lectura por bloques; validar ZIP y devolver error controlado. Probar archivo vacío, corrupto y alta relación de compresión.

### DT-18. Trabajos síncronos y validación API incompleta

- **Avance:** la API comparte la validación de requirements y comprueba tipos, cantidad y tamaño antes de unir la lista. Hay una cola persistente PostgreSQL optativa: API con `async=true`, formularios HTMX mediante configuración explícita, límite de 100 trabajos activos, 15 minutos y 20 MB por intento, dos intentos, cancelación y recuperación tras interrupción. Un proceso hijo solo calcula y el worker guarda los resultados al comprobar la concesión del trabajo.
- **Validación y pendiente:** se verificaron migraciones, bloqueo y reinicio tras terminar realmente el worker con PostgreSQL aislado y proveedor simulado. Falta validar con carga y proveedores reales. El contrato síncrono permanece por compatibilidad y todavía puede exceder el límite de Gunicorn; la cola necesita un worker activo y no tiene retención automática.
- **Evidencia histórica:** la API unía elementos sin validar sus tipos y ejecutaba el escaneo dentro de la solicitud.
- **Impacto:** tareas largas bloquean workers o exceden timeout; entradas mal formadas pueden causar 500 y registros `running` abandonados.
- **Aceptación:** unificar validación de tipos, tamaño y cantidad; mover escaneos a cola persistente con límites, timeouts, reintentos, cancelación y recuperación de trabajos interrumpidos. Probar reinicio de worker y entradas inválidas.

### DT-19. Reportes temporales acumulados y nombres inseguros

- **Avance:** las descargas web y API generan todos los formatos en archivos temporales privados y sin nombre persistente; se cierran tras la respuesta o ante errores. Solo se conserva metadata con ruta nula, ligada al escaneo. Pruebas cubren ambos canales, todos los formatos y errores de generación.
- **Pendiente:** los archivos y rutas generados por versiones anteriores no se eliminan automáticamente; requieren inventario y limpieza administrativa segura.
- **Evidencia:** rutas de descarga crean archivos `delete=False` sin limpieza ([`web/reports/routes.py`](web/reports/routes.py#L76)); PDF usa `tempfile.mktemp` ([línea 137](web/reports/routes.py#L137), [API](web/api/routes.py#L388)).
- **Impacto:** acumulación de información y consumo de disco; `mktemp` deja una ventana entre obtener y abrir el nombre.
- **Aceptación:** usar archivos creados de forma segura o streaming, definir retención y limpieza tras entrega y errores, y restringir acceso al almacenamiento. Probar generación repetida, excepciones y limpieza.

### DT-20. Comparaciones sin identidad estable del proyecto

- **Contención acordada:** se desactivaron temporalmente la comparación histórica automática y la tendencia del dashboard hasta disponer de identidades de proyecto; las rutas conservan comprobaciones de acceso. La comparación explícita de versiones de paquetes no se afecta.
- **Evidencia:** [`scan_compare`](web/scans/routes.py#L330) selecciona el escaneo completado anterior globalmente y compara solo IDs de vulnerabilidad.
- **Impacto:** puede comparar proyectos o usuarios diferentes; una vulnerabilidad en paquetes/versiones distintos puede contarse como resuelta o sin cambios incorrectamente.
- **Aceptación:** asociar análisis a proyecto/ámbito y comparar inventarios equivalentes usando identidad normalizada de paquete, versión y asesoría; tratar fuentes incompletas como indeterminadas. Probar proyectos intercalados y misma CVE en varios paquetes.

### DT-21. Resolución de dependencias puede cambiar la versión solicitada

- **Avance:** todas las rutas de dependencias usan el mismo adaptador de pip y exigen un pin exacto. Se comprueba que el nombre normalizado y la versión efectiva del artefacto raíz coincidan con lo solicitado según PEP 440, sin sustituir por otra versión. CLI y portal muestran la versión solicitada, la efectiva y el origen del artefacto; la resolución transitiva del CLI también muestra el origen de cada paquete. Se incluye SHA-256 cuando el reporte de pip lo proporciona, sin exponer credenciales, rutas ni parámetros de URL. El CLI puede guardar estos datos con `--dependency-report`. Los errores se propagan en CLI y portal, en lugar de presentarse como una lista vacía.
- **Verificación:** pruebas sin red con pip real y wheels locales cubren equivalencia de versiones, resolución transitiva y versión inexistente; fixtures cubren errores del proveedor, raíz distinta, procedencia y CLI/web.
- **Límites y pendiente:** la persistencia del reporte del CLI es opcional; el portal no guarda la procedencia como historial. El origen y el hash reportados no acreditan por sí solos la integridad del artefacto. El resultado resuelto es una lista para el entorno de pip, no un grafo de relaciones ni un lockfile; las dependencias declaradas pueden incluir extras y condiciones. La preparación de metadatos puede ejecutar código de construcción, por lo que requiere fuentes confiables y aislamiento. Ampliar la validación a proveedores reales e intérpretes soportados cuando se autorice.
- **Evidencia:** [`resolve_package_version`](core/scanner.py#L850) considera una respuesta OSV sin error como confirmación de versión; si fallan fuentes busca la versión más reciente. [`get_dependency_tree`](core/scanner.py#L919) puede descargar la última versión si falla la solicitada.
- **Impacto:** el árbol mostrado puede no corresponder al artefacto evaluado; una búsqueda de vulnerabilidades vacía no prueba que la versión exista en PyPI.
- **Aceptación:** resolver existencia/versión contra metadatos o lockfile, registrar versión solicitada y efectiva y no sustituir automáticamente sin consentimiento. Probar error de proveedor y versión inexistente.

### DT-22. Límites de permisos y costes en IA

- **Avance:** se exige rol analyst/admin y habilitación explícita del administrador mediante `AI_EXTERNAL_ANALYSIS_ENABLED=true`; la interfaz advierte del envío externo y posibles costes. Las dos rutas comparten un máximo de 10 solicitudes por usuario/hora y auditan el inicio sin registrar metadatos ni claves. Se probaron permisos, configuración y cuota compartida con proveedores simulados.
- **Pendiente:** cuotas por organización/proyecto y métricas de coste real cuando existan proyectos; el límite requiere el almacenamiento Redis configurado y operativo en despliegues con varios procesos.
- **Evidencia:** las rutas de análisis requieren solo sesión ([`web/ai/routes.py`](web/ai/routes.py#L28), [línea 137](web/ai/routes.py#L137)), no el rol `analyst`; envían nombres y resúmenes de vulnerabilidades al proveedor.
- **Impacto:** cualquier usuario autenticado puede iniciar análisis con coste y divulgar metadatos de paquetes, sujeto a configuración del proveedor.
- **Aceptación:** definir rol, cuotas y autorización por ámbito; informar y obtener la aprobación/configuración necesaria antes de enviar metadatos; auditar solicitudes y límites sin registrar claves.

### DT-29. Arranque PostgreSQL incompatible con el controlador instalado

- **Estado:** corregido y verificado con la imagen Docker y PostgreSQL.
- **Evidencia:** en la imagen construida, SQLAlchemy 2.1.10 seleccionó `psycopg` para `postgresql://`, pero `requirements.txt` instala `psycopg2-binary`; las migraciones fallaban con `ModuleNotFoundError: No module named 'psycopg'`.
- **Corrección:** [`web/config.py`](web/config.py) selecciona `postgresql+psycopg2://` cuando no se especifica controlador, sin modificar URLs que ya lo especifican. Se probaron las migraciones reales y las variantes de URL.

## P2 — Diseño, calidad y operación

### DT-23. Pruebas y CI no protegen suficientemente el comportamiento

- **Avance:** 253 pruebas pasaron sin red y con repositorio de solo lectura; 31 pruebas que contactan proveedores o descargan paquetes se omitieron y requieren `--run-external`. El E2E verifica CLI → HTTP real en loopback → API → persistencia → reportes, con proveedores simulados tanto exitosos como fallidos. Se preparó un workflow con suite offline, matriz focalizada Python 3.8–3.15 y lint obligatorio; se eliminó `|| true` del lint anterior. Se validó el YAML con actionlint y se repitieron 28 pruebas focalizadas en Python 3.8 y 3.15. Actions permanece desactivado; el workflow no se ejecutó en GitHub.
- **Pendiente:** las pruebas externas heredadas incluyen diagnósticos sin aserciones y supuestos obsoletos: no se han certificado contra proveedores reales y no son controles de aceptación. Ampliar gradualmente la matriz más allá de las pruebas focalizadas del CLI; revisar los workflows de release y configurar protección de rama antes de reactivar Actions.
- **Evidencia histórica:** había pruebas dependientes de proveedores sin separación explícita, un archivo E2E vacío y un workflow de lint que ocultaba fallos y no ejecutaba pytest.
- **Impacto:** regresiones como DT-01 pueden pasar sin detectarse; los resultados dependen del entorno y red.
- **Aceptación:** pruebas deterministas con fixtures para parsers/proveedores, pruebas de contrato y API con base de datos aislada y una ruta E2E; ejecutar pytest y controles obligatorios en CI, con matriz de Python acordada. Mantener pruebas externas separadas y optativas.

### DT-24. Declaraciones de seguridad y configuración necesitan revisión

- **Avance:** la fábrica valida en producción la clave y la duración de sesión; se rechazan claves vacías, solo con espacios, con prefijos de ejemplo o menores de 32 bytes, y duraciones no positivas. Un valor no entero identifica la variable en el error de arranque. La sesión permanente se renueva con la actividad y expira por defecto tras ocho horas de inactividad; pruebas con reloj controlado cubren renovación y vencimiento. Se verificó el inicio de sesión con CSRF real y cookies de producción `Secure`, `HttpOnly`, `SameSite=Lax` y con expiración. Redis registra cada sesión web: cerrar sesión revoca también las copias de su cookie, sin afectar otras sesiones; se verificaron expiración y revocación con Redis real aislado.
- **Evidencia histórica:** la validación del secreto y la activación de sesión permanente no estaban garantizadas, a pesar de las declaraciones de configuración.
- **HTTPS:** se probó un proxy TLS local aislado con certificado temporal, Gunicorn y Redis reales. Sin confiar explícitamente en la IP del proxy, Gunicorn trató la solicitud como HTTP y CSRF no exigió referente HTTPS; al configurar `FORWARDED_ALLOW_IPS` con la IP del proxy aislado, la comprobación se aplicó y el inicio/cierre de sesión funcionó por HTTPS. El despliegue real debe restringir el acceso directo a Gunicorn, configurar IPs de proxy confiables y verificar su propio certificado y red.
- **Límites:** la longitud no demuestra aleatoriedad ni unicidad. Flask mantiene cookies firmadas, no cifradas. Las sesiones anteriores a este cambio requieren volver a iniciar sesión; perder los registros de Redis también las cierra. No existe gestión de otras sesiones desde la interfaz ni revocación de tokens API mediante el cierre de sesión. Docker selecciona producción por defecto; la fábrica usa desarrollo si `FLASK_ENV` no está definido.
- **Aceptación:** configuración, renovación, expiración y revocación verificadas localmente; la validación de HTTPS y aislamiento en el despliegue real continúa como requisito operacional.

### DT-25. Código duplicado y responsabilidades mezcladas

- **Avance:** se eliminó la definición inaccesible duplicada de `sanitize_input`; la serialización de reportes web/API y el contrato de cobertura se comparten. CLI y portal ahora utilizan [`core/severity.py`](core/severity.py) para normalizar severidad y CVSS; Lambda Layer usa la misma normalización de nombres de `packaging` que los demás canales. Se corrigieron casos con listas de severidad incompletas y la pérdida de CVSS 0.0 en dos respuestas JSON.
- **Separación gradual:** el procesamiento de respuestas OSV y la extracción de severidad se movieron a [`core/osv_parser.py`](core/osv_parser.py), manteniendo HTTP, caché y el acceso anterior a `scanner.extract_severity`. Hay pruebas del contrato y de respuestas inválidas.
- **Resolución compartida:** [`core/dependencies.py`](core/dependencies.py) centraliza el uso de pip, la comprobación de identidad y la procedencia; los adaptadores anteriores conservan sus formas principales de retorno. Se eliminaron implementaciones duplicadas del escáner y utilidades.
- **Pendiente:** separar gradualmente las responsabilidades restantes del escáner sin una reescritura masiva; existen otros formateadores y rutas que todavía requieren revisión de contratos.
- **Evidencia histórica:** había dos definiciones de `sanitize_input` y dos implementaciones divergentes de normalización de severidad; el escáner todavía combina clientes, caché, parsing y subprocess.
- **Impacto:** contratos inconsistentes, correcciones que no llegan a todos los canales y dificultad para probar fuentes por separado.
- **Aceptación:** tras fijar los contratos de DT-01/02, extraer modelos y adaptadores mínimos, validadores específicos y una normalización compartida; conservar comportamiento deseado mediante pruebas de regresión. Evitar una reescritura masiva.

### DT-26. Documentación, ejemplos y despliegue divergentes

- **Avance:** se actualizaron instrucciones web, credenciales, HTTPS, referencia CLI y ejemplos para explicar fuentes parciales, comparación, políticas de salida y uso seguro de tokens. Se corrigió Compose para propagar al portal y workers la clave y otras variables inyectadas por el entorno; un `docker compose config` aislado confirmó el fallo anterior y la corrección sin mostrar valores.
- **Vista previa local:** se actualizaron portal y worker en Compose conservando los contenedores PostgreSQL y Redis y sus datos. Se verificaron salud del API, acceso al login, rechazo de POST sin CSRF y redirección del dashboard anónimo. Esta vista previa usa HTTP de desarrollo y no equivale a validar producción.
- **Evidencia histórica:** el README y los ejemplos describían opciones o garantías incompatibles con el comportamiento; Compose podía ignorar secretos inyectados en el entorno si existía un valor en `.env`.
- **Pendiente:** validar TLS, aislamiento y ejemplos contra el despliegue real; la documentación y los controles no sustituyen esa comprobación operacional.

### DT-27. Gestión de secretos y artefactos versionados

- **Avance:** se revisaron localmente el archivo anterior y tres revisiones del historial con una heurística que no mostró candidatos, sin revelar valores. Esto no demuestra ausencia de secretos: verificar y revocar cualquier credencial real expuesta. `.env` se retiró del índice en el commit local `2ec6a4c`, conservando el archivo local.
- **Prevención:** `sh scripts/check-staged-secrets.sh` ejecuta Gitleaks sobre cambios preparados. El workflow preparado añade un escaneo del rango de commits introducidos, con binario fijado y checksum; descarta toda la salida de Gitleaks y falla ante detección o error. Se probó localmente con una credencial sintética. Actions sigue desactivado: el control no se ejecuta ni es obligatorio hasta activar CI y configurar protección de rama.
- **Evidencia histórica:** `.env` estaba entre los archivos rastreados por Git, pese a estar incluido en `.gitignore`.
- **Impacto:** un archivo de configuración rastreado puede facilitar la exposición accidental de secretos; no se afirma que contenga secretos reales.
- **Pendiente:** activar y exigir el control solo cuando se autorice CI y se revisen los workflows de release. La retirada del seguimiento no elimina el historial; coordinar rotación y tratamiento del historial si se identifica exposición real. Compose conserva valores PostgreSQL de ejemplo que deben sustituirse antes de desplegar.

### DT-28. Ciclo de vida y observabilidad de reportes

- **Avance:** ambos canales comparten serialización y generación; se preserva CVSS 0.0 en reportes y respuestas JSON. Los reportes nuevos usan archivos temporales privados y la metadata permanece hasta borrar el escaneo. Se audita la preparación exitosa o fallida, sin contenido del reporte; una preparación exitosa no garantiza la entrega completa al cliente. El comando administrativo `inventory-legacy-reports --root RUTA` inventaría de manera no destructiva las rutas heredadas registradas, indicando estado y límites de la raíz.
- **Inventario local:** en `/tmp` del portal, cuatro referencias registradas figuran como `missing`; no se hallaron archivos coincidentes sin metadata en esa ubicación ni en el worker inspeccionado. Esto no cubre otras rutas o contenedores históricos. No se eliminó ningún archivo ni metadata. Se propusieron 90 días solo como referencia para la revisión, no como política aprobada.
- **Evidencia histórica:** varias rutas repetían serialización y creación de metadatos; las comprobaciones por veracidad perdían CVSS 0.0.
- **Pendiente:** ejecutar el inventario en cada instancia o almacenamiento histórico correspondiente, inventariar archivos sin metadata y acordar retención y limpieza antes de borrar nada. La retención y protección de logs dependen de la plataforma.
- **Aceptación:** formatos, autorización, limpieza de temporales, auditoría e inventario cubiertos por pruebas; el tratamiento real de artefactos heredados depende del inventario y de una política acordada.

## Orden propuesto para comenzar el desarrollo

1. **Contención:** DT-06 y DT-08 antes de exponer el portal; definir aislamiento DT-07; cerrar DT-04 y DT-05. Revisar DT-27 de manera privada.
2. **Contrato de confianza:** DT-01, DT-02 y DT-03 juntos; después DT-09, DT-10, DT-11 y DT-13. Definir qué significa completo, parcial y no analizado antes de ampliar fuentes.
3. **Automatización confiable:** DT-14, DT-15, DT-16 y DT-23; comprobar instalación del wheel y ejecutar un flujo CLI→reporte con fixtures conocidas.
4. **Operación del portal:** DT-12, DT-17, DT-18, DT-19, DT-20, DT-22 y DT-24; limitar costes y carga antes de aumentar concurrencia.
5. **Evolución incremental:** DT-21, DT-25, DT-26 y DT-28; mejorar precisión de árboles, sostenibilidad y documentación.

Cada entrega debería incluir propietario, estimación, pruebas de regresión, criterios de aceptación y una migración cuando cambie el esquema o contrato de API. No cerrar una deuda solo por modificar el código: verificar los resultados y estados visibles en todos los canales afectados.

## Mejoras de producto después de estabilizar

- Definir un inventario reproducible por proyecto: origen, lockfile, entorno y dependencias directas/transitivas; distinguir declaración de resolución efectiva.
- Mantener identificadores y aliases de asesorías para deduplicar entre fuentes, sin perder procedencia ni incertidumbre de coincidencia.
- Ofrecer políticas de CI explícitas por severidad, estado de cobertura y excepciones con caducidad y justificación.
- Mostrar cobertura por fuente y paquete, actualización de datos, versiones afectadas y evidencia de remediación; añadir métricas de precisión y completitud con un corpus conocido.
- Tratar licencias, SBOM y análisis IA como complementos con procedencia y límites claros, no como sustitutos de resultados verificables.

## Hoja de ruta: AWS, comparación y versión 5

Decisiones de alcance: una cuenta y una región AWS inicialmente; acceso para
analistas y administradores; sincronización automática diaria y manual mediante
credenciales temporales de la cadena estándar de AWS, sin almacenar claves en
la aplicación. Las capas podrán proceder de AWS o de ZIP. La búsqueda de
alternativas considerará hasta cinco versiones estables recientes de PyPI y
deberá analizar cada candidata antes de compararla.

1. **Fuentes y confiabilidad:** completar DT-09, DT-10, DT-11 y DT-13; limitar
   tiempos de red y no ocultar cobertura parcial. Preservar la procedencia,
   fecha y evidencia de cada hallazgo.
2. **Comparación de versiones — avance:** el portal compara una versión instalada con una versión
   exacta elegida y distingue hallazgos compartidos, nuevos y ausentes. Se ofrecen
   candidatas recientes de PyPI, incluyendo compatibilidad y cobertura cuando se
   conozcan. Se muestran resultados OSV y se analizan hasta cinco candidatas
   estables de PyPI; la compatibilidad aún no se comprueba. Un menor número de
   hallazgos no demuestra seguridad ni compatibilidad con el entorno o las
   dependencias transitivas.
3. **AWS Inspector y capas — avance:** se importan hallazgos activos y cobertura
   por cuenta/región mediante worker diario y cola manual; falta validación con
   una cuenta real. Pendiente: asociar cada versión de capa con sus paquetes
   y funciones, y agrupar paquetes comunes entre capas. Distinguir asociaciones
   demostradas de asociaciones posibles: Inspector evalúa funciones elegibles y
   no todos los hallazgos identifican de forma inequívoca la capa responsable.
   Limitar lecturas y descompresión de ZIP (DT-17); ninguna integración debe
   modificar recursos AWS ni activar servicios automáticamente.
4. **Versión 5 — proyectos:** introducir proyectos y pertenencia explícita,
   permisos por proyecto, inventarios y escaneos históricos asociados. Migrar
   registros anteriores sin asignarlos silenciosamente a otros usuarios.
   Integrar las comparaciones y agrupaciones con ese ámbito.
5. **Hacia una alternativa competitiva a ORT:** extender gradualmente la
   resolución reproducible y los ecosistemas; añadir curación de metadatos,
   análisis de licencias y código fuente, motor de políticas, excepciones
   auditables, SBOM y reportes interoperables. Medir precisión, cobertura,
   rendimiento y usabilidad con corpus y criterios públicos antes de afirmar
   superioridad. ORT ya ofrece Analyzer, Downloader, Scanner, Advisor, Evaluator
   y Reporter; esta lista es una referencia funcional, no una comparación de
   rendimiento ni una afirmación de paridad.

Fuentes consultadas: [ORT Toolchain](https://oss-review-toolkit.org/ort/),
[Inspector para Lambda](https://docs.aws.amazon.com/inspector/latest/user/scanning-lambda.html)
y [ListLayers](https://docs.aws.amazon.com/lambda/latest/api/API_ListLayers.html).
Inspector excluye, entre otros casos, funciones no actualizadas o invocadas en
los últimos 90 días; una respuesta vacía no demuestra ausencia de riesgos.

## Validación realizada y límites

- Entorno local `.venv`: `python -m pytest --collect-only -q` completó la recolección; `python -m pytest test/unit/test_cli.py test/unit/test_license_analyzer.py -q` pasó **23 pruebas**; `python -m pytest test/unit/test_core.py -q -k 'sanitize_input or empty_file'` pasó **3 pruebas**.
- El Python global no pudo recolectar toda la suite por ausencia de `nvdlib`. Las 13 pruebas seleccionadas de tareas y validación web fallaron en ese entorno por ausencia de `flask_login`; esto demuestra un entorno incompleto, no 13 defectos independientes del producto. `.venv` tampoco tenía `flask_login`, por lo que no se ejecutó el portal integrado.
- Reproducciones controladas sin red: entrada sin versión con salida 0; omisión de rangos/marcadores; pérdida de un hallazgo simulado en consola y datos CI; SARIF con estado `failed` y `executionSuccessful: true`.
- Pylance informó principalmente imports no resueltos en el intérprete seleccionado, incluidos componentes web; no se interpretaron automáticamente como defectos del código.
- No se instalaron dependencias ni se modificaron entornos existentes. Quedan pendientes suite completa con dependencias, PostgreSQL/Redis aislados, pruebas de autorización y despliegue, contratos de proveedores y revisión de seguridad especializada.

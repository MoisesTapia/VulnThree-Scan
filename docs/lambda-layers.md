# Escaneo de AWS Lambda Layers

VulnThree permite escanear Lambda Layers de AWS para detectar vulnerabilidades en las dependencias empaquetadas.

## ¿Qué es una Lambda Layer?

Una Lambda Layer es un archivo ZIP que contiene código, librerías o datos compartidos que se montan en `/opt` dentro del entorno de ejecución de una función Lambda. Para Python, los paquetes se instalan típicamente en:

```
python/
└── lib/
    └── python3.x/
        └── site-packages/
            ├── requests/
            ├── requests-2.31.0.dist-info/
            ├── flask/
            ├── flask-3.0.0.dist-info/
            └── ...
```

## Cómo funciona el escaneo

1. Se sube el archivo ZIP de la Lambda Layer
2. VulnThree extrae los paquetes leyendo los directorios `.dist-info/METADATA` y `.egg-info/PKG-INFO`
3. Se identifica nombre y versión de cada paquete
4. Se ejecuta el escaneo de vulnerabilidades contra OSV, NVD y Snyk
5. Se generan los resultados con severidades y recomendaciones

### Detección de paquetes

El sistema busca estos patrones en el ZIP:
- `*/<nombre>-<version>.dist-info/METADATA` (formato moderno wheel)
- `*/<nombre>-<version>.egg-info/PKG-INFO` (formato legacy egg)

Si no encuentra metadata, busca un `requirements.txt` dentro del ZIP como fallback.

La subida se limita a 50 MB; el ZIP puede contener hasta 10.000 entradas y
100 MB descomprimidos en total. El `requirements.txt` de respaldo se limita a
50.000 bytes y debe ser UTF-8. Los ZIP cifrados, dañados o que excedan los
límites se rechazan con un error. La extracción no descomprime el resto del
contenido ni verifica el CRC de entradas que no necesita leer.

## Desde la interfaz web

1. Navegar a **Scans** (`/scans/`)
2. Seleccionar la pestaña **Lambda Layer**
3. Subir el archivo ZIP
4. Click en "Upload & Scan"
5. Los resultados aparecen inline y el escaneo queda en el historial

## Desde la API REST

```bash
curl -X POST http://localhost:8080/api/v1/scans/lambda-layer \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -F "file=@my-layer.zip"
```

Respuesta:
```json
{
  "id": 15,
  "scan_type": "lambda_layer",
  "total_packages": 12,
  "total_vulnerabilities": 3,
  "critical_count": 1,
  "high_count": 1,
  "medium_count": 1,
  "low_count": 0,
  "status": "completed",
  "results": [...]
}
```

## Desde el CLI (via API push)

También es posible escanear localmente y subir los resultados:

```bash
# Escanear localmente y pushear resultados
vulnthree-scan --lambda-layer my-layer.zip --push-to http://localhost:8080/api/v1/scans/push \
  --token YOUR_API_TOKEN
```

## Integración con CI/CD

### GitHub Actions

```yaml
- name: Scan Lambda Layer
  run: |
    curl -X POST ${{ secrets.VULNTHREE_URL }}/api/v1/scans/lambda-layer \
      -H "Authorization: Bearer ${{ secrets.VULNTHREE_TOKEN }}" \
      -F "file=@dist/layer.zip" \
      -o scan-result.json
    
    # Fail if critical vulnerabilities found
    CRITICAL=$(jq '.critical_count' scan-result.json)
    if [ "$CRITICAL" -gt "0" ]; then
      echo "Critical vulnerabilities found!"
      exit 1
    fi
```

## Limitaciones

- Tamaño máximo de upload: depende de la configuración de Gunicorn/proxy (por defecto sin límite estricto)
- Solo detecta paquetes Python (no Node.js, Java, etc.)
- Requiere que el ZIP contenga metadata estándar (dist-info o egg-info)
- Layers con solo código (sin site-packages) no producirán resultados

## Árbol de Dependencias

Cada paquete escaneado ofrece la opción de ver sus dependencias declaradas:

1. En el detalle del escaneo, click en **Dependencies** junto a un paquete
2. Se muestra la lista de dependencias declaradas
3. Para escanear una dependencia, indica una versión exacta en un nuevo escaneo

### API

```
POST /scans/dependencies/<package_name>?version=<version>&scan_id=<id>
```

Requiere sesión, CSRF y permisos de escritura en el proyecto del escaneo.

Respuesta JSON:
```json
{
  "package": "flask",
  "version": "3.0.0",
  "dependencies": ["werkzeug", "jinja2", "itsdangerous", "click", "blinker"],
  "resolution": {
    "requested_name": "flask",
    "requested_version": "3.0.0",
    "artifact": null,
    "metadata": {
      "name": "Flask",
      "version": "3.0.0",
      "source": "https://pypi.org",
      "requirements_available": true
    }
  }
}
```

O como partial HTMX (si `HX-Request` header está presente), devuelve HTML con
la lista y el origen de los metadatos. Las declaraciones pueden incluir
dependencias opcionales o condicionadas y no representan una resolución
transitiva. El portal no resuelve ni ejecuta artefactos.


# 🔍 vulnthree

`vulnthree` es una herramienta CLI en Python para escanear vulnerabilidades de seguridad en librerías y sus dependencias, usando la base de datos de OSV.dev. Soporta múltiples formatos de reporte incluyendo JSON, SPDX, CycloneDX y SWID.

## 🚀 Instalación

Clona el repositorio y asegúrate de tener Python 3.8+:

```bash
git clone https://github.com/tuusuario/vulnthree.git
cd vulnthree
pip install -r requirements.txt
```

## 🧪 Comandos disponibles

### Escanear una o varias librerías específicas
```bash
python3 vulnthree.py -sl flask==2.0
```

### Escanear un archivo requirements.txt
```bash
python3 vulnthree.py -sr requirements.txt
```

### Mostrar dependencias declaradas (sin resolver)
```bash
python3 vulnthree.py -dt flask==2.0 urllib3==1.23
```

### Resolver e imprimir árbol de dependencias final (con pip)
```bash
python3 vulnthree.py -rt flask==2.0 urllib3==1.23
```

### Resolver árbol y escanear automáticamente vulnerabilidades
```bash
python3 vulnthree.py -rt flask==2.0 urllib3==1.23 --scan-after-resolve
```

## 📄 Formatos de salida

Puedes generar reportes con los siguientes flags:

| Flag       | Descripción                            |
|------------|----------------------------------------|
| `-o`       | JSON plano (`reports/output.json`)     |
| `-spdx`    | Formato SPDX (`reports/output.spdx.json`) |
| `-cdx`     | Formato CycloneDX (`reports/output.cdx.json`) |
| `-swid`    | Formato SWID (`reports/output.swid.json`) |
| `-oa`      | Todos los formatos anteriores           |

Ejemplo con salida SPDX:
```bash
python3 vulnthree.py -rt flask==2.0 --scan-after-resolve -o -spdx
```

## 🤖 Integración con ChatGPT

Puedes usar ChatGPT para analizar los resultados:

```bash
python3 vulnthree.py -sl flask==2.0 -gpt -token <TU_API_KEY>
```

O usa `.env` para evitar pasar el token por línea de comandos (future release):

```
OPENAI_API_KEY=tu_token_aqui
```

## 👨‍💻 Autor

Desarrollado por `cl0wnr3v` 🐍✨

---
¡Contribuciones y PRs son bienvenidos!

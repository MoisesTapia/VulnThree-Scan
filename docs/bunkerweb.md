# BunkerWeb: evaluación de integración

## Estado

La integración es una propuesta: BunkerWeb **no está instalado ni validado**
en este proyecto. La evaluación del 29 de diciembre de 2026 identificó
[BunkerWeb 1.6.20](https://github.com/bunkerity/bunkerweb/releases/tag/v1.6.20)
como versión estable; consulta sus
[instrucciones oficiales](https://docs.bunkerweb.io/1.6.20/quickstart-guide/)
antes de desplegar. La guía recomienda al menos 2 CPU y 8 GB de RAM para
pruebas o pocas aplicaciones.

## Arquitectura propuesta

`Cliente → HTTPS/BunkerWeb → red privada → Gunicorn/VulnThree`

PostgreSQL y Redis no deben ser accesibles desde el exterior. Solo el proxy
debe recibir tráfico público; restringe también su interfaz de administración.
Usa redes y credenciales separadas para el proxy y la aplicación.

## Requisitos para un laboratorio

1. Definir dominio, certificados, redes y una versión fijada de BunkerWeb.
2. Bloquear acceso directo a Gunicorn y configurar `FORWARDED_ALLOW_IPS`
   únicamente con las IP confiables del proxy. El proxy debe sobrescribir las
   cabeceras reenviadas, sin confiar en valores proporcionados por el cliente.
3. Configurar de forma segura la IP real del cliente: el limitador de login
   utiliza `remote_addr` y, de lo contrario, podría agrupar a todos los usuarios
   bajo la dirección del proxy.
4. Probar límites compatibles con archivos ZIP de hasta 50 MB, tiempos de
   escaneo, CSRF, HTMX, login y API Bearer. Revisar falsos positivos del WAF,
   privacidad y retención de logs.
5. Verificar HTTPS, certificados, aislamiento y fallos en un laboratorio antes
   de habilitar tráfico real. BunkerWeb no sustituye autenticación, permisos ni
   límites de la aplicación.

No existe todavía un Compose de producción validado para esta integración.

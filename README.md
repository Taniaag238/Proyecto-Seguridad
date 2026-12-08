# ARCANA — Comunicación segura

Proyecto académico de Seguridad, desarrollado por un equipo de cuatro integrantes. Aplicación de escritorio Python/PySide6 para transferir mensajes y documentos entre dos equipos mediante TCP y criptografía híbrida. Su objetivo es demostrar confidencialidad, comprobación de integridad y rechazo de transferencias alteradas. No es un producto de seguridad auditado ni debe utilizarse con información sensible real.

## Descarga y ejecución

[Descargar ARCANA v1.0.0 para Windows](https://github.com/Taniaag238/Proyecto-Seguridad/releases/download/v1.0.0/ARCANA-Windows.zip)

### Instrucciones

1. Descargar el archivo `ARCANA-Windows.zip`.
2. Descomprimir completamente el archivo.
3. Abrir la carpeta `ARCANA`.
4. Ejecutar `ARCANA.exe`.

No es necesario instalar Python ni dependencias adicionales.

**Nota:** Windows puede mostrar advertencias de seguridad
debido a que el ejecutable no cuenta con una firma digital
comercial.

## Funcionalidades

- Conexión IPv4, resolución de MAC en LAN y solicitud de llave pública.
- Camellia-256 CBC con HMAC y AES-256 GCM para contenido; RSA-3072 OAEP y esquema híbrido ECC P-384 para la contraseña de sesión.
- SHA-384 del original, SHA-512 del cifrado y BLAKE2b de la contraseña cifrada.
- Comparación manual de huellas SHA-256 y autenticación HMAC-SHA256 del paquete.
- Recepción de archivos de cualquier extensión hasta 50 MiB, sin sobrescribir archivos existentes.
- Simulación de tres alteraciones, registros de recepción y limpieza de temporales.

## Instalación desde código fuente (Windows)

Recomendado: Python 3.12 o 3.13 de 64 bits. Desde PowerShell en la raíz del repositorio:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m src.main
```

Si se usa Python 3.13, sustituir `-3.12` por `-3.13`. Para ejecutar únicamente la aplicación basta instalar `requirements.txt`.

## Uso entre dos computadoras

1. Conectar ambos equipos a una LAN confiable y utilizar la misma versión del programa (protocolo v2).
2. En el receptor, abrir Recibir, seleccionar el puerto (5000 por defecto) e iniciar el servidor. Compartir la IPv4 recomendada con el emisor. Si no funciona, comprobar la interfaz de red con `ipconfig`.
3. En el emisor, abrir Conexión, introducir IP y puerto, seleccionar algoritmos y solicitar la llave pública. Verificar la MAC mostrada como dato de red, no como prueba de identidad.
4. Comparar la huella SHA-256 completa de la llave seleccionada con la que muestra el receptor mediante un canal independiente confiable. Confirmar únicamente si coinciden.
5. En Enviar, escribir un mensaje o seleccionar un archivo y realizar el envío. El indicador de actividad no representa un porcentaje exacto.
6. En Recibir, comprobar el resultado «Sistema listo», las validaciones y el archivo en `received/`. Si no llega confirmación al emisor, comprobar el receptor antes de reenviar.
7. Detener el servidor al finalizar. Al reiniciarlo se generan nuevas llaves y debe repetirse la conexión y verificación.

Si Windows bloquea la conexión, autorizar únicamente el puerto utilizado en la red privada de confianza; no desactivar el firewall ni exponer el puerto a Internet. Algunas redes Wi-Fi aíslan clientes.

## Pruebas y compilación

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

Con el entorno virtual activo:

```powershell
powershell -ExecutionPolicy Bypass -File .\build_windows.ps1
.\dist\ARCANA\ARCANA.exe
Compress-Archive -Path .\dist\ARCANA -DestinationPath .\ARCANA-Windows.zip -Force
```

Distribuir la carpeta completa `dist/ARCANA`, incluida `_internal`. Comprobar el ejecutable en otro Windows sin Python antes de publicarlo. No versionar el ZIP de distribución, `build/` ni `dist/`.

## Documentación técnica

- [Arquitectura](docs/arquitectura.md)
- [Protocolo v2](docs/protocolo.md)
- [Seguridad y limitaciones](docs/seguridad.md)
- [Plan de pruebas y evidencias](docs/pruebas.md)
- `docs/entregables/`: reporte académico final.

## Manejo seguro

No publicar llaves privadas, contraseñas de sesión, archivos recibidos, registros sensibles ni capturas con datos personales. La confirmación de huella no autentica al emisor; no existe protección contra repetición ni autenticación de la respuesta TCP. Consultar las limitaciones en seguridad.md. El protocolo v2 no es compatible con v1.

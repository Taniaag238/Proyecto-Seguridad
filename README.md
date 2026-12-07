# ARCANA

Sistema de comunicación segura mediante criptografía híbrida y validación de integridad.

Proyecto académico de Seguridad — equipo de cuatro integrantes.

## Estado

Aplicación de escritorio con cifrado híbrido, transferencia TCP y validación de integridad. No utilizar para proteger información real.

## Instalación (Windows / PowerShell)

Recomendado: Python 3.12 o 3.13 de 64 bits.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m src.main
```

Si tienes Python 3.13, sustituye `-3.12` por `-3.13`.

## Pruebas iniciales

```powershell
.\.venv\Scripts\python.exe -m pytest
```

Las pruebas cubren criptografía, protocolo, servicios, red e interfaz.

## Estructura

- `src/crypto`: algoritmos, hashes y llaves.
- `src/network`: TCP, MAC y protocolo.
- `src/services`: flujos de envío y recepción.
- `src/models`: modelos de transferencia.
- `src/ui`: interfaz gráfica.
- `src/utils`: configuración y utilidades.
- `tests`: pruebas.
- `docs`: documentación y entregables.

## Próximos pasos

Validar la aplicación en dos computadoras y preparar el ejecutable. Confirmar con el docente la aceptación de ECC como módulo adicional. No subir llaves privadas ni datos de transferencias al repositorio.

## Dirección IP del receptor

La pantalla Recibir destaca la IPv4 de la ruta preferida del sistema, permite copiarla y consultar las demás direcciones. Se actualiza cada cinco segundos. La recomendación es orientativa: con VPN, varias interfaces o redes sin ruta predeterminada, puede ser necesario elegir otra IP de la misma red que el emisor.

## Ajustes finales (protocolo v2)
Actualiza ambas computadoras: esta versión no es compatible con el protocolo anterior.
Inicia el receptor, solicita su llave desde el emisor y compara la huella SHA-256 completa por un canal independiente antes de pulsar Confirmar. La confirmación es manual; no autentica al emisor ni evita repeticiones de paquetes. Las llaves cambian al reiniciar el servidor.
Se calcula SHA-384 antes de cifrar; se validan BLAKE2b y SHA-512 antes de descifrar, SHA-384 después y HMAC-SHA256 del paquete antes de guardar. Los nombres inválidos se rechazan. La barra de actividad no representa un porcentaje real.

### Compilar en Windows
Con el entorno virtual activo, ejecutar `powershell -ExecutionPolicy Bypass -File .\build_windows.ps1`. Distribuir la carpeta completa `dist/ARCANA`, no solamente el EXE. Probar en otro equipo Windows sin Python. El script no ha sido probado en Windows en esta revisión.

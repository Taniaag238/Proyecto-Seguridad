# Plan de pruebas y evidencias

## Preparación

Usar dos equipos autorizados en la misma LAN, ambos con protocolo v2. Crear archivos ficticios PDF, TXT, PNG y ZIP; no usar información personal. Registrar fecha, versión/commit, sistema operativo, algoritmos, resultado observado y evidencia. Ejecutar `python -m pytest -v` desde la raíz con dependencias de desarrollo instaladas.

## Matriz de pruebas manuales

| ID | Procedimiento | Resultado esperado |
|---|---|---|
| P01 | Iniciar receptor, conectar desde otro equipo y comparar MAC con adaptador correcto | IP y MAC correspondientes; llave pública disponible |
| P02 | Solicitar llave y comparar huella completa | Coincidencia; confirmar manualmente |
| P03 | No confirmar una huella o detectar discrepancia | No proceder con el envío desde la interfaz |
| P04 | Enviar texto y archivo con Camellia/RSA | Recepción íntegra |
| P05 | Repetir con AES/RSA | Recepción íntegra |
| P06 | Repetir con Camellia/ECC | Recepción íntegra |
| P07 | Repetir con AES/ECC | Recepción íntegra |
| P08 | Simular alteración de contraseña cifrada | Rechazo BLAKE2b; sin archivo definitivo |
| P09 | Simular alteración del contenido cifrado | Rechazo SHA-512; sin archivo definitivo |
| P10 | Simular alteración del hash original | Rechazo SHA-384; sin archivo definitivo |
| P11 | Ejecutar pruebas de autenticación de metadatos y etiqueta ausente | Rechazo del paquete |
| P12 | Enviar dos archivos con el mismo nombre | No sobrescribir; sufijo numérico |
| P13 | Probar archivo sin extensión y archivo de 20 MiB | Recepción íntegra |
| P14 | Seleccionar archivo superior a 50 MiB | Rechazo por tamaño |
| P15 | Intentar enviar texto vacío | Rechazo por validación |
| P16 | Detener servidor e intentar conectar | Error de conexión comprensible |
| P17 | Reiniciar servidor y solicitar nueva llave | Nueva huella; repetir comprobación |
| P18 | Inspeccionar temporales tras éxito y rechazo | Sin archivos cifrados pendientes en condiciones normales |
| P19 | Reducir ventana y desplazarse en cada pantalla | Controles y mensajes accesibles |
| P20 | Ejecutar distribución completa en Windows sin Python | Aplicación inicia y permite transferencia |

## Verificación independiente

En ambos equipos calcular SHA-384 del archivo original y del recibido, usando sus rutas reales:

```powershell
Get-FileHash -LiteralPath '.\prueba.pdf' -Algorithm SHA384
Get-FileHash -LiteralPath '.\received\prueba.pdf' -Algorithm SHA384
Get-ChildItem -Force '.\received\.pendientes'
```

Los hashes deben coincidir en una transferencia correcta. En pruebas negativas comprobar que no aparece un nuevo archivo definitivo y que el temporal se elimina. No confundir un archivo previamente recibido con uno generado por la prueba negativa.

## Pruebas automatizadas

Los archivos `tests/test_camellia.py`, `test_aes.py`, `test_rsa.py`, `test_ecc.py`, `test_hashes.py` y `test_key_manager.py` cubren primitivas y llaves; `test_protocol.py`, `test_network.py`, `test_mac_resolver.py` y `test_local_addresses.py` cubren red; `test_sender.py`, `test_receiver.py`, `test_file_service.py`, `test_config.py` y `test_ui.py` cubren servicios, configuración e interfaz. Registrar cualquier prueba omitida y su motivo; una prueba omitida no equivale a aprobada.

## Registro de evidencias

| ID | Fecha / commit | Resultado observado | Evidencia | Estado |
|---|---|---|---|---|
| P__ | Pendiente | Pendiente | Captura o salida de terminal | Sin registrar |

El plan describe resultados esperados, no certifica que las pruebas físicas o la compilación hayan sido realizadas. Adjuntar las evidencias reales al reporte académico, ocultando secretos y datos personales. Una prueba automatizada no sustituye la demostración entre dos equipos.

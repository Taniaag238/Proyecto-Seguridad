# Seguridad de ARCANA

## 1. Mecanismos implementados

| Mecanismo | Aplicación |
|---|---|
| Secreto de sesión | 32 bytes aleatorios mediante os.urandom; no es una contraseña humana |
| HKDF-SHA256 | Derivación de claves con contextos diferenciados |
| Camellia-256 CBC | IV aleatorio de 16 bytes, PKCS7 y HMAC-SHA256 sobre IV y cifrado; claves independientes |
| AES-256 GCM | Nonce aleatorio de 12 bytes y etiqueta de autenticación |
| RSA-3072 OAEP | Protección del secreto de sesión con SHA-256 y MGF1-SHA256 |
| ECC P-384 | ECDH efímero, HKDF-SHA256 y AES-GCM para proteger el secreto; esquema híbrido tipo ECIES, no certificación de un estándar ECIES |
| SHA-384 | 48 bytes del contenido original, calculado antes de cifrar |
| SHA-512 | 64 bytes del contenido cifrado |
| BLAKE2b | 64 bytes del secreto de sesión cifrado |
| HMAC-SHA256 del paquete | Autentica algoritmos, nombre, hashes, longitudes y contenido cifrado con clave derivada independiente |
| Huella SHA-256 | 32 bytes del DER SubjectPublicKeyInfo, representados en hexadecimal |

## 2. Vulnerabilidades y medidas

| Riesgo | Medida | Limitación residual |
|---|---|---|
| Intercepción | Cifrado híbrido | Metadatos y hashes visibles en tránsito |
| Alteración | Hashes, HMAC y GCM | Hashes sin clave no autentican por sí solos |
| Intermediario | Comparación manual de huella por canal independiente | Depende de la comprobación humana; no autentica al emisor |
| Rutas maliciosas | Rechazo de separadores, caracteres inválidos y nombres reservados de Windows | No analiza malware en el contenido |
| Sobrescritura | Creación exclusiva y sufijos | No evita consumo de disco |
| Archivos temporales | Limpieza mediante finally y eliminación de escrituras parciales ante errores previstos | Fallos del sistema o permisos pueden impedir limpieza; no es borrado seguro |
| Paquetes excesivos | Límites de tamaño y timeout | No hay control integral de abuso o concurrencia |
| Repetición | Sin mecanismo específico | Un paquete válido puede volver a aceptarse durante la vigencia de las llaves |
| Confirmación falsificada | Sin autenticación de RESULT | No constituye prueba de entrega |

## 3. Administración y operación segura

- Comparar toda la huella de la llave correcta (RSA o ECC) antes de confirmar. Si difiere, cancelar y revisar el destino. Repetir tras reiniciar el receptor.
- No compartir llaves privadas ni secretos de sesión. El flujo normal usa llaves en memoria; las funciones auxiliares de serialización privada generan PEM sin cifrar y no deben utilizarse para exportar secretos sin protección adicional.
- Usar una LAN autorizada y limitar el puerto TCP en el firewall. Detener el servidor al terminar.
- Usar archivos de prueba ficticios. No abrir archivos recibidos de remitentes desconocidos. Proteger `received/` con permisos del sistema operativo.
- Revisar capturas y registros antes de publicarlos: ocultar datos personales, IP/MAC reales si no son necesarias, rutas de usuario y secretos. Nunca incluir llaves privadas.
- No subir `.venv`, `keys/`, `received/`, `temp/`, `logs/`, `.env` ni artefactos de compilación al historial Git.

## 4. Alcance de las garantías

ARCANA demuestra confidencialidad del contenido y detección de alteraciones bajo los supuestos del diseño. No garantiza integridad absoluta, identidad del emisor, no repudio, protección frente a repetición, disponibilidad ante ataques ni confidencialidad en reposo. Tampoco ofrece secreto hacia adelante garantizado frente al compromiso posterior de la llave privada del receptor. Los hashes originales visibles pueden revelar coincidencias de contenido. Se recomienda TLS autenticado, identidad del emisor y control de repetición para una evolución futura. La aceptación docente del módulo ECC como algoritmo adicional debe confirmarse.

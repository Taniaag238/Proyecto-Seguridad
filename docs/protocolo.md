# Protocolo ARCANA v2
TCP: cabecera ARCA (4 bytes), versión 2 (1), tipo (1), longitud big-endian (4). Tipos: solicitud de llave (1), respuesta PEM (2), transferencia (3), resultado (4).
Paquete: identificadores simétrico/asimétrico (1 byte cada uno), longitud de nombre (2), nombre UTF-8, SHA-384 (48), SHA-512 (64), BLAKE2b (64), longitud de contraseña cifrada (2), contraseña cifrada, longitud de mensaje cifrado (8), mensaje cifrado y etiqueta HMAC-SHA256 (32). HMAC sobre el paquete sin etiqueta, con llave independiente derivada de la contraseña mediante HKDF. Se comprueba antes de guardar. Los hashes se verifican en su fase correspondiente para conservar las demostraciones de alteración.
La huella SHA-256 del DER de la llave pública se compara manualmente por un canal independiente. No hay autenticación del emisor ni protección contra replay; la respuesta TCP tampoco está autenticada. No compatible con v1.

## Secuencia de intercambio

```mermaid
sequenceDiagram
 participant E as Emisor
 participant R as Receptor
 E->>R: KEY_REQUEST (ID asimétrico)
 R-->>E: KEY_RESPONSE (PEM pública)
 Note over E,R: Comparación manual de huella por canal independiente
 E->>R: TRANSFER (paquete cifrado y autenticado)
 R->>R: Validaciones y almacenamiento si procede
 R-->>E: RESULT (estado y mensaje)
```

Cada intercambio del cliente abre una conexión TCP. Los identificadores simétricos son 1 Camellia y 2 AES; los asimétricos 1 RSA y 2 ECC. RESULT comienza con un byte (1 éxito, 0 fallo) seguido del mensaje UTF-8. La cabecera ocupa 10 bytes. El máximo de trama útil es 51 MiB; el límite de archivo original es 50 MiB. El timeout de socket es 120 segundos, no una garantía de duración total.

## Orden de validación

1. Interpretar la trama y comprobar formato, algoritmos, longitudes y nombre.
2. Guardar temporal cifrado; validar BLAKE2b y SHA-512.
3. Recuperar contraseña con llave privada y descifrar contenido (verificando HMAC de Camellia o etiqueta GCM).
4. Validar SHA-384 del contenido recuperado.
5. Verificar HMAC del paquete serializado sin etiqueta, con contexto HKDF `ARCANA/metadata/v2`.
6. Guardar archivo definitivo solo si todas las verificaciones pasan; limpiar temporal mediante finally.

Una etiqueta ausente no permite guardar el archivo: la validación HMAC falla. Los errores de formato pueden rechazarse antes de crear un temporal. Ante pérdida de respuesta, el emisor no puede asegurar si el receptor guardó el archivo. La respuesta no es una prueba criptográfica de entrega.

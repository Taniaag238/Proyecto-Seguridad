# Seguridad (propuesta)

Camellia-256 CBC con HMAC y claves independientes; AES-256 GCM; RSA-OAEP; esquema híbrido ECC pendiente de aprobación docente. SHA-384 del original, SHA-512 del cifrado y BLAKE2b de la clave cifrada. Verificar huellas de llaves por canal independiente. La MAC no autentica identidad. No registrar secretos. No borrar originales.

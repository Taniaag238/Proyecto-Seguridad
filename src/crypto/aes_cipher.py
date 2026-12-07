# REF-004
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.crypto.key_manager import derive_keys
from src.utils.exceptions import DecryptionError, IntegrityError

CT_001 = b"Arcana/aes-256-gcm"
CT_002 = 12


# REF-005
def encrypt(plaintext: bytes, password: bytes) -> bytes:
    key, _ = derive_keys(password, CT_001)
    v_001 = os.urandom(CT_002)
    return v_001 + AESGCM(key).encrypt(v_001, plaintext, None)


# REF-006
def decrypt(blob: bytes, password: bytes) -> bytes:
    if len(blob) < CT_002 + 16:
        raise DecryptionError("Formato de mensaje cifrado inválido")
    key, _ = derive_keys(password, CT_001)
    try:
        return AESGCM(key).decrypt(blob[:CT_002], blob[CT_002:], None)
    except InvalidTag as exc:
        raise IntegrityError("Etiqueta GCM inválida: mensaje alterado o password incorrecto") from exc

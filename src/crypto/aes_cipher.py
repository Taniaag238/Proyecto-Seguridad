"""AES-256-GCM (módulo simétrico adicional). Formato: nonce(12) || ciphertext+tag."""
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.crypto.key_manager import derive_keys
from src.utils.exceptions import DecryptionError, IntegrityError

_INFO = b"CipherLink/aes-256-gcm"
_NONCE = 12


def encrypt(plaintext: bytes, password: bytes) -> bytes:
    key, _ = derive_keys(password, _INFO)
    nonce = os.urandom(_NONCE)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def decrypt(blob: bytes, password: bytes) -> bytes:
    if len(blob) < _NONCE + 16:
        raise DecryptionError("Formato de mensaje cifrado inválido")
    key, _ = derive_keys(password, _INFO)
    try:
        return AESGCM(key).decrypt(blob[:_NONCE], blob[_NONCE:], None)
    except InvalidTag as exc:
        raise IntegrityError("Etiqueta GCM inválida: mensaje alterado o password incorrecto") from exc

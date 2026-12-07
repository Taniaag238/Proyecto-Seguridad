"""Camellia-256 en modo CBC + HMAC-SHA256 (cifrar y luego autenticar).

Formato: IV(16) || ciphertext || tag(32). Llaves de cifrado y MAC independientes,
derivadas del password de sesión.
"""
import hmac as _hmac
import os

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives import hmac as crypto_hmac
from cryptography.hazmat.primitives.ciphers import Cipher, modes

try:  # cryptography >= 48 mueve Camellia a "decrepit"
    from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia
except ImportError:  # versiones anteriores
    from cryptography.hazmat.primitives.ciphers.algorithms import Camellia

from src.crypto.key_manager import derive_keys
from src.utils.exceptions import DecryptionError, IntegrityError

_INFO = b"CipherLink/camellia-256-cbc-hmac-sha256"
_IV = 16
_TAG = 32


def _tag(mac_key: bytes, data: bytes) -> bytes:
    h = crypto_hmac.HMAC(mac_key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def encrypt(plaintext: bytes, password: bytes) -> bytes:
    enc_key, mac_key = derive_keys(password, _INFO)
    iv = os.urandom(_IV)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(Camellia(enc_key), modes.CBC(iv)).encryptor()
    body = iv + enc.update(padded) + enc.finalize()
    return body + _tag(mac_key, body)


def decrypt(blob: bytes, password: bytes) -> bytes:
    if len(blob) < _IV + 16 + _TAG or (len(blob) - _IV - _TAG) % 16:
        raise DecryptionError("Formato de mensaje cifrado inválido")
    enc_key, mac_key = derive_keys(password, _INFO)
    body, tag = blob[:-_TAG], blob[-_TAG:]
    if not _hmac.compare_digest(tag, _tag(mac_key, body)):
        raise IntegrityError("Etiqueta de autenticación inválida: mensaje alterado o password incorrecto")
    iv, ct = body[:_IV], body[_IV:]
    dec = Cipher(Camellia(enc_key), modes.CBC(iv)).decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    try:
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError as exc:
        raise DecryptionError("Relleno inválido") from exc

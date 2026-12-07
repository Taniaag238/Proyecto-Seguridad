"""Esquema híbrido ECC (módulo asimétrico adicional): ECDH P-384 efímero + HKDF + AES-GCM.

Formato: eph_pub(97, X9.62 sin comprimir) || nonce(12) || ciphertext+tag.
"""
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from src.utils.exceptions import DecryptionError, KeyFormatError

_CURVE = ec.SECP384R1()
_EPH_LEN = 97
_NONCE = 12
_INFO = b"CipherLink/ecies-p384-aes256gcm"


def _key(shared: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_INFO).derive(shared)


def encrypt_password(password: bytes, public_key) -> bytes:
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or public_key.curve.name != _CURVE.name:
        raise KeyFormatError("Se requiere una llave pública EC P-384")
    eph = ec.generate_private_key(_CURVE)
    eph_pub = eph.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    key = _key(eph.exchange(ec.ECDH(), public_key))
    nonce = os.urandom(_NONCE)
    return eph_pub + nonce + AESGCM(key).encrypt(nonce, password, eph_pub)


def decrypt_password(encrypted: bytes, private_key) -> bytes:
    if not isinstance(private_key, ec.EllipticCurvePrivateKey) or private_key.curve.name != _CURVE.name:
        raise KeyFormatError("Se requiere una llave privada EC P-384")
    if len(encrypted) < _EPH_LEN + _NONCE + 16:
        raise DecryptionError("Formato inválido")
    eph_pub, nonce, ct = (
        encrypted[:_EPH_LEN],
        encrypted[_EPH_LEN : _EPH_LEN + _NONCE],
        encrypted[_EPH_LEN + _NONCE :],
    )
    try:
        peer = ec.EllipticCurvePublicKey.from_encoded_point(_CURVE, eph_pub)
        key = _key(private_key.exchange(ec.ECDH(), peer))
        return AESGCM(key).decrypt(nonce, ct, eph_pub)
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("No se pudo descifrar el password (llave incorrecta o dato alterado)") from exc

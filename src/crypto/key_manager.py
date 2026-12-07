# REF-022
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.utils.config import RSA_KEY_BITS
from src.utils.exceptions import KeyFormatError

CT_010 = 32


def generate_password() -> bytes:
    # REF-023
    return os.urandom(CT_010)


def derive_keys(password: bytes, info: bytes) -> tuple[bytes, bytes]:
    # REF-024
    v_016 = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=info).derive(password)
    return v_016[:32], v_016[32:]


def generate_rsa_keypair(bits: int = RSA_KEY_BITS):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def generate_ecc_keypair():
    return ec.generate_private_key(ec.SECP384R1())


def public_pem(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def private_pem(private_key) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


# REF-025
def load_public_key(pem: bytes):
    try:
        key = serialization.load_pem_public_key(pem)
    except ValueError as exc:
        raise KeyFormatError("Llave pública inválida") from exc
    if not isinstance(key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
        raise KeyFormatError("Tipo de llave no soportado")
    return key


# REF-026
def load_private_key(pem: bytes):
    try:
        return serialization.load_pem_private_key(pem, password=None)
    except (ValueError, TypeError) as exc:
        raise KeyFormatError("Llave privada inválida") from exc


# REF-027
def fingerprint(public_key):
    import hashlib
    v_017 = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(v_017).hexdigest()

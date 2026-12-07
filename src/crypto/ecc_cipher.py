# REF-016
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from src.utils.exceptions import DecryptionError, KeyFormatError

CT_006 = ec.SECP384R1()
CT_007 = 97
CT_008 = 12
CT_009 = b"Arcana/ecies-p384-aes256gcm"


# REF-017
def fn_002(shared: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=CT_009).derive(shared)


# REF-018
def encrypt_password(password: bytes, public_key) -> bytes:
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or public_key.curve.name != CT_006.name:
        raise KeyFormatError("Se requiere una llave pública EC P-384")
    v_010 = ec.generate_private_key(CT_006)
    v_011 = v_010.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    key = fn_002(v_010.exchange(ec.ECDH(), public_key))
    v_012 = os.urandom(CT_008)
    return v_011 + v_012 + AESGCM(key).encrypt(v_012, password, v_011)


# REF-019
def decrypt_password(encrypted: bytes, private_key) -> bytes:
    if not isinstance(private_key, ec.EllipticCurvePrivateKey) or private_key.curve.name != CT_006.name:
        raise KeyFormatError("Se requiere una llave privada EC P-384")
    if len(encrypted) < CT_007 + CT_008 + 16:
        raise DecryptionError("Formato inválido")
    v_013, v_014, v_015 = (
        encrypted[:CT_007],
        encrypted[CT_007 : CT_007 + CT_008],
        encrypted[CT_007 + CT_008 :],
    )
    try:
        peer = ec.EllipticCurvePublicKey.from_encoded_point(CT_006, v_013)
        key = fn_002(private_key.exchange(ec.ECDH(), peer))
        return AESGCM(key).decrypt(v_014, v_015, v_013)
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("No se pudo descifrar el password (llave incorrecta o dato alterado)") from exc

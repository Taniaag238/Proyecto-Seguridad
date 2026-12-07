# REF-010
import hmac as _hmac
import os

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives import hmac as crypto_hmac
from cryptography.hazmat.primitives.ciphers import Cipher, modes

# REF-011
try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia
# REF-012
except ImportError:
    from cryptography.hazmat.primitives.ciphers.algorithms import Camellia

from src.crypto.key_manager import derive_keys
from src.utils.exceptions import DecryptionError, IntegrityError

CT_003 = b"Arcana/camellia-256-cbc-hmac-sha256"
CT_004 = 16
CT_005 = 32


# REF-013
def fn_001(mac_key: bytes, data: bytes) -> bytes:
    h = crypto_hmac.HMAC(mac_key, hashes.SHA256())
    h.update(data)
    return h.finalize()


# REF-014
def encrypt(plaintext: bytes, password: bytes) -> bytes:
    v_002, v_003 = derive_keys(password, CT_003)
    iv = os.urandom(CT_004)
    padder = padding.PKCS7(128).padder()
    v_004 = padder.update(plaintext) + padder.finalize()
    enc = Cipher(Camellia(v_002), modes.CBC(iv)).encryptor()
    v_005 = iv + enc.update(v_004) + enc.finalize()
    return v_005 + fn_001(v_003, v_005)


# REF-015
def decrypt(blob: bytes, password: bytes) -> bytes:
    if len(blob) < CT_004 + 16 + CT_005 or (len(blob) - CT_004 - CT_005) % 16:
        raise DecryptionError("Formato de mensaje cifrado inválido")
    v_006, v_007 = derive_keys(password, CT_003)
    v_009, tag = blob[:-CT_005], blob[-CT_005:]
    if not _hmac.compare_digest(tag, fn_001(v_007, v_009)):
        raise IntegrityError("Etiqueta de autenticación inválida: mensaje alterado o password incorrecto")
    iv, ct = v_009[:CT_004], v_009[CT_004:]
    dec = Cipher(Camellia(v_006), modes.CBC(iv)).decryptor()
    v_008 = dec.update(ct) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    try:
        return unpadder.update(v_008) + unpadder.finalize()
    except ValueError as exc:
        raise DecryptionError("Relleno inválido") from exc

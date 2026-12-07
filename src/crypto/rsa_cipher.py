# REF-028
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from src.utils.exceptions import DecryptionError, KeyFormatError


# REF-029
def fn_003():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def encrypt_password(password: bytes, public_key) -> bytes:
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise KeyFormatError("Se requiere una llave pública RSA")
    return public_key.encrypt(password, fn_003())


def decrypt_password(encrypted: bytes, private_key) -> bytes:
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise KeyFormatError("Se requiere una llave privada RSA")
    try:
        return private_key.decrypt(encrypted, fn_003())
    except ValueError as exc:
        raise DecryptionError("No se pudo descifrar el password (llave incorrecta o dato alterado)") from exc

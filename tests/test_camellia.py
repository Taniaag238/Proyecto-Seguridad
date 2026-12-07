import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, modes

from src.crypto import camellia_cipher as c
from src.crypto.camellia_cipher import Camellia
from src.crypto.key_manager import generate_password
from src.utils.exceptions import DecryptionError, IntegrityError


def test_rfc3713_vector_camellia256():
    key = bytes.fromhex("0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff")
    pt = bytes.fromhex("0123456789abcdeffedcba9876543210")
    enc = Cipher(Camellia(key), modes.ECB()).encryptor()
    assert enc.update(pt) + enc.finalize() == bytes.fromhex("9acc237dff16d76c20ef7c919e3a7509")


@pytest.mark.parametrize("data", [b"", b"a", b"x" * 16, b"hola mundo" * 1000])
def test_roundtrip(data):
    pw = generate_password()
    assert c.decrypt(c.encrypt(data, pw), pw) == data


def test_iv_is_random():
    pw = generate_password()
    assert c.encrypt(b"igual", pw) != c.encrypt(b"igual", pw)


def test_tamper_ciphertext_iv_and_tag():
    pw = generate_password()
    blob = bytearray(c.encrypt(b"mensaje secreto", pw))
    for pos in (0, 20, len(blob) - 1):
        bad = bytearray(blob)
        bad[pos] ^= 1
        with pytest.raises(IntegrityError):
            c.decrypt(bytes(bad), pw)


def test_wrong_password():
    blob = c.encrypt(b"x", generate_password())
    with pytest.raises(IntegrityError):
        c.decrypt(blob, generate_password())


def test_truncated():
    with pytest.raises(DecryptionError):
        c.decrypt(b"corto", generate_password())

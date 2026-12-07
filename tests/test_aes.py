import pytest

from src.crypto import aes_cipher as a
from src.crypto.key_manager import generate_password
from src.utils.exceptions import DecryptionError, IntegrityError


@pytest.mark.parametrize("data", [b"", b"a", b"hola" * 5000])
def test_roundtrip(data):
    pw = generate_password()
    assert a.decrypt(a.encrypt(data, pw), pw) == data


def test_tamper_and_wrong_password():
    pw = generate_password()
    blob = bytearray(a.encrypt(b"secreto", pw))
    blob[15] ^= 1
    with pytest.raises(IntegrityError):
        a.decrypt(bytes(blob), pw)
    with pytest.raises(IntegrityError):
        a.decrypt(a.encrypt(b"x", pw), generate_password())


def test_truncated():
    with pytest.raises(DecryptionError):
        a.decrypt(b"x", generate_password())

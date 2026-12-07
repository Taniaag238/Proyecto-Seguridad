import pytest

from src.crypto import ecc_cipher as e
from src.crypto.key_manager import generate_ecc_keypair, generate_password, generate_rsa_keypair
from src.utils.exceptions import DecryptionError, KeyFormatError


def test_roundtrip():
    priv = generate_ecc_keypair()
    pw = generate_password()
    assert e.decrypt_password(e.encrypt_password(pw, priv.public_key()), priv) == pw


def test_wrong_key_and_tamper():
    priv, other = generate_ecc_keypair(), generate_ecc_keypair()
    enc = e.encrypt_password(generate_password(), priv.public_key())
    with pytest.raises(DecryptionError):
        e.decrypt_password(enc, other)
    for pos in (3, 100, len(enc) - 1):
        bad = bytearray(enc)
        bad[pos] ^= 1
        with pytest.raises(DecryptionError):
            e.decrypt_password(bytes(bad), priv)


def test_truncated_and_type():
    with pytest.raises(DecryptionError):
        e.decrypt_password(b"corto", generate_ecc_keypair())
    with pytest.raises(KeyFormatError):
        e.encrypt_password(b"x", generate_rsa_keypair(2048).public_key())

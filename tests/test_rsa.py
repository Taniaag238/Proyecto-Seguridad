import pytest

from src.crypto import rsa_cipher as r
from src.crypto.key_manager import generate_ecc_keypair, generate_password, generate_rsa_keypair
from src.utils.exceptions import DecryptionError, KeyFormatError


@pytest.fixture(scope="module")
def keys():
    return generate_rsa_keypair(), generate_rsa_keypair()


def test_roundtrip(keys):
    priv, _ = keys
    pw = generate_password()
    assert r.decrypt_password(r.encrypt_password(pw, priv.public_key()), priv) == pw


def test_oaep_is_randomized(keys):
    priv, _ = keys
    pw = generate_password()
    assert r.encrypt_password(pw, priv.public_key()) != r.encrypt_password(pw, priv.public_key())


def test_wrong_private_key(keys):
    priv, other = keys
    enc = r.encrypt_password(generate_password(), priv.public_key())
    with pytest.raises(DecryptionError):
        r.decrypt_password(enc, other)


def test_tampered(keys):
    priv, _ = keys
    enc = bytearray(r.encrypt_password(generate_password(), priv.public_key()))
    enc[5] ^= 1
    with pytest.raises(DecryptionError):
        r.decrypt_password(bytes(enc), priv)


def test_wrong_key_type(keys):
    with pytest.raises(KeyFormatError):
        r.encrypt_password(b"x", generate_ecc_keypair().public_key())

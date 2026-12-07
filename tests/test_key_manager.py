import pytest

from src.crypto import key_manager as km
from src.utils.exceptions import KeyFormatError


def test_public_pem_roundtrip():
    priv = km.generate_rsa_keypair(2048)
    pub = km.load_public_key(km.public_pem(priv.public_key()))
    assert pub.public_numbers() == priv.public_key().public_numbers()


def test_private_pem_roundtrip():
    priv = km.generate_ecc_keypair()
    loaded = km.load_private_key(km.private_pem(priv))
    assert loaded.private_numbers() == priv.private_numbers()


def test_invalid_pem():
    with pytest.raises(KeyFormatError):
        km.load_public_key(b"no es una llave")
    with pytest.raises(KeyFormatError):
        km.load_private_key(b"no es una llave")


def test_derive_keys_independent():
    enc, mac = km.derive_keys(km.generate_password(), b"x")
    assert enc != mac and len(enc) == len(mac) == 32


def test_public_fingerprint_roundtrip():
    from src.crypto.key_manager import fingerprint, generate_ecc_keypair, public_pem, load_public_key
    key = generate_ecc_keypair().public_key()
    assert len(fingerprint(key)) == 64
    assert fingerprint(key) == fingerprint(load_public_key(public_pem(key)))

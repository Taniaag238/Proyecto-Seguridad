import hashlib

from src.crypto import hash_service as h


def test_known_vectors():
    assert h.sha384(b"abc") == hashlib.sha384(b"abc").digest()
    assert h.sha384(b"abc").hex().startswith("cb00753f45a35e8b")
    assert h.sha512(b"abc").hex().startswith("ddaf35a193617aba")
    assert h.blake2b(b"abc").hex().startswith("ba80a53f981c4d0d")


def test_lengths():
    assert len(h.sha384(b"x")) == 48
    assert len(h.sha512(b"x")) == 64
    assert len(h.blake2b(b"x")) == 64


def test_verify():
    assert h.verify(h.sha512(b"a"), h.sha512(b"a"))
    assert not h.verify(h.sha512(b"a"), h.sha512(b"b"))

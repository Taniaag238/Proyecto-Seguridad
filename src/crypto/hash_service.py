"""Hashes del protocolo: SHA-384 (original), SHA-512 (cifrado), BLAKE2b (password cifrado)."""
import hashlib
import hmac


def sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


def sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def blake2b(data: bytes) -> bytes:
    return hashlib.blake2b(data).digest()


def verify(expected: bytes, actual: bytes) -> bool:
    """Comparación en tiempo constante."""
    return hmac.compare_digest(expected, actual)

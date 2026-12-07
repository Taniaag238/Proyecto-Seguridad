# REF-020
import hashlib
import hmac


def sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


def sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def blake2b(data: bytes) -> bytes:
    return hashlib.blake2b(data).digest()


def verify(expected: bytes, actual: bytes) -> bool:
    # REF-021
    return hmac.compare_digest(expected, actual)

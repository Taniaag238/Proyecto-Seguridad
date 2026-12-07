"""Validaciones de integridad del receptor. Cada una lanza IntegrityError si falla."""
from src.crypto import hash_service as h
from src.models.packet import TransferPacket
from src.utils.exceptions import IntegrityError


def validate_blake2(packet: TransferPacket) -> None:
    if not h.verify(packet.blake2_password, h.blake2b(packet.encrypted_password)):
        raise IntegrityError("Comunicación alterada: el hash Blake2 del password cifrado no coincide")


def validate_sha512(packet: TransferPacket) -> None:
    if not h.verify(packet.sha512_encrypted, h.sha512(packet.encrypted_message)):
        raise IntegrityError("Error: el hash SHA-512 del mensaje cifrado no coincide")


def validate_sha384(packet: TransferPacket, plaintext: bytes) -> None:
    if not h.verify(packet.sha384_original, h.sha384(plaintext)):
        raise IntegrityError("Vulneración detectada: el hash SHA-384 del mensaje original no coincide")

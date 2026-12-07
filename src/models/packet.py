"""Paquete de transferencia (formato binario, big-endian).

sym(1) asym(1) name_len(2) name | sha384_original(48) sha512_encrypted(64)
blake2_password(64) | pass_len(2) encrypted_password | msg_len(8) encrypted_message
"""
import struct
from dataclasses import dataclass

from src.utils.exceptions import ProtocolError

SYM_CAMELLIA, SYM_AES = 1, 2
ASYM_RSA, ASYM_ECC = 1, 2

SYM_NAMES = {SYM_CAMELLIA: "Camellia-256", SYM_AES: "AES-256"}
ASYM_NAMES = {ASYM_RSA: "RSA", ASYM_ECC: "ECC (P-384)"}

_HASH_LENGTHS = (48, 64, 64)
_HEAD = struct.Struct(">BBH")


def safe_filename(name: str) -> str:
    """Solo el nombre base: evita rutas (path traversal) al guardar en el receptor."""
    name = name.replace("\\", "/").split("/")[-1].strip()
    if name in ("", ".", ".."):
        raise ProtocolError("Nombre de archivo inválido")
    return name


@dataclass
class TransferPacket:
    sym_alg: int
    asym_alg: int
    filename: str
    sha384_original: bytes
    sha512_encrypted: bytes
    blake2_password: bytes
    encrypted_password: bytes
    encrypted_message: bytes

    def pack(self) -> bytes:
        hashes = (self.sha384_original, self.sha512_encrypted, self.blake2_password)
        if tuple(len(h) for h in hashes) != _HASH_LENGTHS:
            raise ProtocolError("Longitud de hash inválida")
        name = safe_filename(self.filename).encode("utf-8")
        return b"".join(
            (
                _HEAD.pack(self.sym_alg, self.asym_alg, len(name)),
                name,
                *hashes,
                struct.pack(">H", len(self.encrypted_password)),
                self.encrypted_password,
                struct.pack(">Q", len(self.encrypted_message)),
                self.encrypted_message,
            )
        )

    @classmethod
    def unpack(cls, data: bytes) -> "TransferPacket":
        pos = 0

        def take(n: int) -> bytes:
            nonlocal pos
            if n < 0 or pos + n > len(data):
                raise ProtocolError("Paquete incompleto")
            chunk = data[pos : pos + n]
            pos += n
            return chunk

        sym, asym, name_len = _HEAD.unpack(take(_HEAD.size))
        if sym not in (SYM_CAMELLIA, SYM_AES) or asym not in (ASYM_RSA, ASYM_ECC):
            raise ProtocolError("Algoritmo no soportado")
        try:
            name = safe_filename(take(name_len).decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise ProtocolError("Nombre de archivo inválido") from exc
        h384, h512, hb2 = (take(n) for n in _HASH_LENGTHS)
        enc_pass = take(struct.unpack(">H", take(2))[0])
        enc_msg = take(struct.unpack(">Q", take(8))[0])
        if pos != len(data):
            raise ProtocolError("Datos sobrantes en el paquete")
        return cls(sym, asym, name, h384, h512, hb2, enc_pass, enc_msg)

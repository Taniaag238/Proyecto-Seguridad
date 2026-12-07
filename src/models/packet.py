# REF-031
import struct
import re
from dataclasses import dataclass

from src.utils.exceptions import ProtocolError

SYM_CAMELLIA, SYM_AES = 1, 2
ASYM_RSA, ASYM_ECC = 1, 2

SYM_NAMES = {SYM_CAMELLIA: "Camellia-256", SYM_AES: "AES-256"}
ASYM_NAMES = {ASYM_RSA: "RSA", ASYM_ECC: "ECC (P-384)"}

CT_011 = (48, 64, 64)
CT_012 = struct.Struct(">BBH")


def safe_filename(name: str) -> str:
    # REF-032
    if (not name or name in (".", "..") or name != name.strip()
            or name.endswith(".") or len(name.encode("utf-8")) > 240
            or re.search(r'[<>:"/\\|?*\x00-\x1f]', name)
            or re.fullmatch(r'CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³]', name.split('.')[0].rstrip().upper())):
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

    metadata_tag: bytes = b""

    # REF-033
    def pack(self) -> bytes:
        if len(self.metadata_tag) not in (0, 32):
            raise ProtocolError("Etiqueta de autenticación inválida")
        hashes = (self.sha384_original, self.sha512_encrypted, self.blake2_password)
        if tuple(len(h) for h in hashes) != CT_011:
            raise ProtocolError("Longitud de hash inválida")
        name = safe_filename(self.filename).encode("utf-8")
        return b"".join(
            (
                CT_012.pack(self.sym_alg, self.asym_alg, len(name)),
                name,
                *hashes,
                struct.pack(">H", len(self.encrypted_password)),
                self.encrypted_password,
                struct.pack(">Q", len(self.encrypted_message)),
                self.encrypted_message,
                self.metadata_tag,
            )
        )

    # REF-034
    @classmethod
    def unpack(cls, data: bytes) -> "TransferPacket":
        v_018 = 0

        def fn_004(n: int) -> bytes:
            nonlocal v_018
            if n < 0 or v_018 + n > len(data):
                raise ProtocolError("Paquete incompleto")
            chunk = data[v_018 : v_018 + n]
            v_018 += n
            return chunk

        sym, asym, name_len = CT_012.unpack(fn_004(CT_012.size))
        if sym not in (SYM_CAMELLIA, SYM_AES) or asym not in (ASYM_RSA, ASYM_ECC):
            raise ProtocolError("Algoritmo no soportado")
        try:
            name = safe_filename(fn_004(name_len).decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise ProtocolError("Nombre de archivo inválido") from exc
        h384, h512, hb2 = (fn_004(n) for n in CT_011)
        v_019 = fn_004(struct.unpack(">H", fn_004(2))[0])
        v_020 = fn_004(struct.unpack(">Q", fn_004(8))[0])
        tag = fn_004(32) if len(data) - v_018 == 32 else b""
        if v_018 != len(data):
            raise ProtocolError("Datos sobrantes en el paquete")
        return cls(sym, asym, name, h384, h512, hb2, v_019, v_020, tag)

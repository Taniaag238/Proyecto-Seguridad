"""Tramas TCP: MAGIC(4) VERSION(1) TIPO(1) LONGITUD(4) | PAYLOAD."""
import socket
import struct

from src.utils.config import MAX_FILE_BYTES
from src.utils.exceptions import ConnectionClosed, ProtocolError

MAGIC = b"CLNK"
VERSION = 1
KEY_REQUEST, KEY_RESPONSE, TRANSFER, RESULT = 1, 2, 3, 4
MAX_PAYLOAD = MAX_FILE_BYTES + 1024 * 1024

_HEADER = struct.Struct(">4sBBI")


def _recv_exact(sock: socket.socket, n: int, *, at_boundary: bool = False) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(n - len(buf), 65536))
        if not chunk:
            if at_boundary and not buf:
                raise ConnectionClosed("Conexión cerrada")
            raise ProtocolError("Conexión cerrada a mitad de una trama")
        buf += chunk
    return bytes(buf)


def send_frame(sock: socket.socket, msg_type: int, payload: bytes = b"") -> None:
    if len(payload) > MAX_PAYLOAD:
        raise ProtocolError("Payload demasiado grande")
    sock.sendall(_HEADER.pack(MAGIC, VERSION, msg_type, len(payload)) + payload)


def recv_frame(sock: socket.socket) -> tuple[int, bytes]:
    magic, version, msg_type, length = _HEADER.unpack(
        _recv_exact(sock, _HEADER.size, at_boundary=True)
    )
    if magic != MAGIC or version != VERSION:
        raise ProtocolError("Trama inválida")
    if msg_type not in (KEY_REQUEST, KEY_RESPONSE, TRANSFER, RESULT):
        raise ProtocolError("Tipo de mensaje desconocido")
    if length > MAX_PAYLOAD:
        raise ProtocolError("Trama excede el tamaño máximo")
    return msg_type, _recv_exact(sock, length)


def encode_result(ok: bool, message: str) -> bytes:
    return (b"\x01" if ok else b"\x00") + message.encode("utf-8")


def decode_result(payload: bytes) -> tuple[bool, str]:
    if not payload:
        raise ProtocolError("Resultado vacío")
    return payload[0] == 1, payload[1:].decode("utf-8", errors="replace")

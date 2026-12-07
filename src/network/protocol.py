# REF-048
import socket
import struct

from src.utils.config import MAX_FILE_BYTES
from src.utils.exceptions import ConnectionClosed, ProtocolError

MAGIC = b"ARCA"
VERSION = 2
KEY_REQUEST, KEY_RESPONSE, TRANSFER, RESULT = 1, 2, 3, 4
MAX_PAYLOAD = MAX_FILE_BYTES + 1024 * 1024

CT_015 = struct.Struct(">4sBBI")


# REF-049
def fn_008(sock: socket.socket, n: int, *, at_boundary: bool = False) -> bytes:
    v_026 = bytearray()
    while len(v_026) < n:
        v_027 = sock.recv(min(n - len(v_026), 65536))
        if not v_027:
            if at_boundary and not v_026:
                raise ConnectionClosed("Conexión cerrada")
            raise ProtocolError("Conexión cerrada a mitad de una trama")
        v_026 += v_027
    return bytes(v_026)


def send_frame(sock: socket.socket, msg_type: int, payload: bytes = b"") -> None:
    if len(payload) > MAX_PAYLOAD:
        raise ProtocolError("Payload demasiado grande")
    sock.sendall(CT_015.pack(MAGIC, VERSION, msg_type, len(payload)) + payload)


# REF-050
def recv_frame(sock: socket.socket) -> tuple[int, bytes]:
    v_028, v_029, msg_type, v_030 = CT_015.unpack(
        fn_008(sock, CT_015.size, at_boundary=True)
    )
    if v_028 != MAGIC or v_029 != VERSION:
        raise ProtocolError("Trama inválida")
    if msg_type not in (KEY_REQUEST, KEY_RESPONSE, TRANSFER, RESULT):
        raise ProtocolError("Tipo de mensaje desconocido")
    if v_030 > MAX_PAYLOAD:
        raise ProtocolError("Trama excede el tamaño máximo")
    return msg_type, fn_008(sock, v_030)


def encode_result(ok: bool, message: str) -> bytes:
    return (b"\x01" if ok else b"\x00") + message.encode("utf-8")


def decode_result(payload: bytes) -> tuple[bool, str]:
    if not payload:
        raise ProtocolError("Resultado vacío")
    return payload[0] == 1, payload[1:].decode("utf-8", errors="replace")

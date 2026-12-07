"""Servidor TCP del receptor: entrega su llave pública y recibe paquetes de transferencia."""
import socket
import threading
from typing import Callable

from src.models.packet import TransferPacket
from src.network import protocol as p
from src.utils.config import DEFAULT_HOST, DEFAULT_PORT, SOCKET_TIMEOUT
from src.utils.exceptions import ConnectionClosed, ProtocolError


class ReceiverServer:
    """
    get_public_key(asym_id) -> bytes PEM de la llave pública solicitada.
    on_packet(packet) -> (ok, mensaje); aquí se conecta la validación del receptor.
    """

    def __init__(
        self,
        get_public_key: Callable[[int], bytes],
        on_packet: Callable[[TransferPacket], tuple[bool, str]],
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        timeout: float = SOCKET_TIMEOUT,
    ):
        self._get_public_key = get_public_key
        self._on_packet = on_packet
        self._timeout = timeout
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self.port = self._sock.getsockname()[1]
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._sock.listen()
        self._sock.settimeout(0.5)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        self._sock.close()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(self._timeout)
            while True:
                try:
                    msg_type, payload = p.recv_frame(conn)
                    self._handle(conn, msg_type, payload)
                except ConnectionClosed:
                    return
                except (ProtocolError, OSError):
                    return  # trama inválida o timeout: se cierra sin responder detalles

    def _handle(self, conn: socket.socket, msg_type: int, payload: bytes) -> None:
        if msg_type == p.KEY_REQUEST:
            if len(payload) != 1:
                raise ProtocolError("Solicitud de llave inválida")
            try:
                pem = self._get_public_key(payload[0])
            except Exception:
                p.send_frame(conn, p.RESULT, p.encode_result(False, "Llave no disponible"))
                return
            p.send_frame(conn, p.KEY_RESPONSE, pem)
        elif msg_type == p.TRANSFER:
            try:
                packet = TransferPacket.unpack(payload)
            except ProtocolError as exc:
                p.send_frame(conn, p.RESULT, p.encode_result(False, str(exc)))
                return
            try:
                ok, message = self._on_packet(packet)
            except Exception:
                ok, message = False, "Error interno del receptor"
            p.send_frame(conn, p.RESULT, p.encode_result(ok, message))
        else:
            raise ProtocolError("Mensaje no esperado")

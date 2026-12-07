"""Cliente TCP del emisor."""
import socket

from src.models.packet import TransferPacket
from src.network import protocol as p
from src.utils.config import DEFAULT_PORT, SOCKET_TIMEOUT
from src.utils.exceptions import NetworkError, ProtocolError


class SenderClient:
    def __init__(self, host: str, port: int = DEFAULT_PORT, timeout: float = SOCKET_TIMEOUT):
        self.host, self.port, self.timeout = host, port, timeout

    def _exchange(self, msg_type: int, payload: bytes) -> tuple[int, bytes]:
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                p.send_frame(sock, msg_type, payload)
                try:
                    return p.recv_frame(sock)
                except (OSError, ProtocolError) as exc:
                    if msg_type == p.TRANSFER:
                        raise NetworkError(f"Entrega sin confirmar: no se recibió la respuesta final. "
                                           f"Comprueba el receptor antes de reenviar. Detalle: {exc}") from exc
                    raise
        except (OSError, ProtocolError) as exc:
            raise NetworkError(f"Fallo de comunicación con {self.host}:{self.port}: {exc}") from exc

    def request_public_key(self, asym_id: int) -> bytes:
        """Pide la llave pública del receptor (asym_id: ASYM_RSA o ASYM_ECC)."""
        msg_type, payload = self._exchange(p.KEY_REQUEST, bytes([asym_id]))
        if msg_type == p.KEY_RESPONSE:
            return payload
        raise NetworkError(p.decode_result(payload)[1] if msg_type == p.RESULT else "Respuesta inesperada")

    def send_packet(self, packet: TransferPacket) -> tuple[bool, str]:
        """Envía el paquete y devuelve (ok, mensaje) del receptor."""
        msg_type, payload = self._exchange(p.TRANSFER, packet.pack())
        if msg_type != p.RESULT:
            raise NetworkError("Respuesta inesperada del receptor")
        return p.decode_result(payload)

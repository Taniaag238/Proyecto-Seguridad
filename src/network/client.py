# REF-038
import socket

from src.models.packet import TransferPacket
from src.network import protocol as p
from src.utils.config import DEFAULT_PORT, SOCKET_TIMEOUT
from src.utils.exceptions import NetworkError, ProtocolError


class SenderClient:
    def __init__(self, host: str, port: int = DEFAULT_PORT, timeout: float = SOCKET_TIMEOUT):
        self.host, self.port, self.timeout = host, port, timeout

    # REF-039
    def mt_001(self, msg_type: int, payload: bytes) -> tuple[int, bytes]:
        try:
            v_021 = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except OSError as exc:
            raise NetworkError(f"No se pudo conectar con {self.host}:{self.port}: {exc}") from exc
        with v_021:
            v_021.settimeout(self.timeout)
            try:
                p.send_frame(v_021, msg_type, payload)
            except (OSError, ProtocolError) as exc:
                raise NetworkError(f"No se pudo completar el envío: {exc}") from exc
            try:
                return p.recv_frame(v_021)
            except (OSError, ProtocolError) as exc:
                if msg_type == p.TRANSFER:
                    raise NetworkError("Entrega sin confirmar: comprueba el receptor antes de reenviar.") from exc
                raise NetworkError(f"No se recibió la respuesta del receptor: {exc}") from exc

    def request_public_key(self, asym_id: int) -> bytes:
        # REF-040
        msg_type, payload = self.mt_001(p.KEY_REQUEST, bytes([asym_id]))
        if msg_type == p.KEY_RESPONSE:
            return payload
        raise NetworkError(p.decode_result(payload)[1] if msg_type == p.RESULT else "Respuesta inesperada")

    def send_packet(self, packet: TransferPacket) -> tuple[bool, str]:
        # REF-041
        msg_type, payload = self.mt_001(p.TRANSFER, packet.pack())
        if msg_type != p.RESULT:
            raise NetworkError("Respuesta inesperada del receptor")
        return p.decode_result(payload)

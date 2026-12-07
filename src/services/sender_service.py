"""Flujo del emisor: conexión, cifrado, hashes y envío."""
from dataclasses import replace
from src.crypto.authentication import metadata_tag

from src.crypto import ASYMMETRIC, SYMMETRIC
from src.crypto import hash_service as h
from src.crypto.key_manager import generate_password, load_public_key
from src.models.packet import ASYM_RSA, SYM_CAMELLIA, TransferPacket
from src.models.transfer import PeerInfo
from src.network.client import SenderClient
from src.network.mac_resolver import resolve_mac
from src.utils.config import DEFAULT_PORT


class SenderService:
    def __init__(self, sym_alg: int = SYM_CAMELLIA, asym_alg: int = ASYM_RSA):
        self.sym_alg = sym_alg
        self.asym_alg = asym_alg

    def connect(self, host: str, port: int = DEFAULT_PORT) -> PeerInfo:
        """Captura la MAC de la contraparte y solicita su llave pública."""
        mac = resolve_mac(host)
        pem = SenderClient(host, port).request_public_key(self.asym_alg)
        return PeerInfo(host, port, mac, load_public_key(pem))

    def build_packet(self, filename: str, data: bytes, peer: PeerInfo) -> TransferPacket:
        original_hash = h.sha384(data)
        password = generate_password()
        encrypted_message = SYMMETRIC[self.sym_alg].encrypt(data, password)
        encrypted_password = ASYMMETRIC[self.asym_alg].encrypt_password(password, peer.public_key)
        packet = TransferPacket(
            sym_alg=self.sym_alg,
            asym_alg=self.asym_alg,
            filename=filename,
            sha384_original=original_hash,
            sha512_encrypted=h.sha512(encrypted_message),
            blake2_password=h.blake2b(encrypted_password),
            encrypted_password=encrypted_password,
            encrypted_message=encrypted_message,
        )

        return replace(packet, metadata_tag=metadata_tag(packet, password))

    def send(self, peer: PeerInfo, filename: str, data: bytes) -> tuple[bool, str]:
        packet = self.build_packet(filename, data, peer)
        return SenderClient(peer.host, peer.port).send_packet(packet)


TAMPER_MODES = {
    "password": "Alterar el password cifrado (debe fallar Blake2)",
    "message": "Alterar el mensaje cifrado (debe fallar SHA-512)",
    "original": "Alterar el hash SHA-384 original (debe fallar SHA-384)",
}


def tamper_packet(packet: TransferPacket, mode: str) -> TransferPacket:
    """Solo para demostrar la detección: cambia un bit del campo indicado."""

    def flip(data: bytes) -> bytes:
        out = bytearray(data)
        out[len(out) // 2] ^= 0x01
        return bytes(out)

    if mode == "password":
        return replace(packet, encrypted_password=flip(packet.encrypted_password))
    if mode == "message":
        return replace(packet, encrypted_message=flip(packet.encrypted_message))
    if mode == "original":
        return replace(packet, sha384_original=flip(packet.sha384_original))
    raise ValueError(f"Modo de alteración desconocido: {mode}")

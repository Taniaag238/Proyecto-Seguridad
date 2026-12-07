"""Flujo del receptor: validaciones, descifrado y entrega del archivo."""
from pathlib import Path

from src.crypto import ASYMMETRIC, SYMMETRIC
from src.crypto.authentication import validate_metadata
from src.crypto.key_manager import generate_ecc_keypair, generate_rsa_keypair, public_pem
from src.models.packet import ASYM_ECC, ASYM_RSA, TransferPacket
from src.services import file_service, validation_service
from src.utils.exceptions import ArcanaError


class ReceiverService:
    def __init__(self, inbox, private_keys: dict | None = None):
        self.inbox = Path(inbox)
        self.private_keys = private_keys or {
            ASYM_RSA: generate_rsa_keypair(),
            ASYM_ECC: generate_ecc_keypair(),
        }

    def get_public_key(self, asym_id: int) -> bytes:
        return public_pem(self.private_keys[asym_id].public_key())

    def handle_packet(self, packet: TransferPacket) -> tuple[bool, str]:
        """Orden: Blake2, SHA-512, password, mensaje, SHA-384, autenticación. Ante cualquier fallo se elimina todo."""
        pending = None
        try:
            pending = file_service.write_pending(self.inbox, packet.encrypted_message)
            validation_service.validate_blake2(packet)
            validation_service.validate_sha512(packet)
            password = ASYMMETRIC[packet.asym_alg].decrypt_password(
                packet.encrypted_password, self.private_keys[packet.asym_alg]
            )
            plaintext = SYMMETRIC[packet.sym_alg].decrypt(pending.read_bytes(), password)
            validation_service.validate_sha384(packet, plaintext)
            validate_metadata(packet, password)
            saved = file_service.save_received(self.inbox, packet.filename, plaintext)
            return True, f"Sistema listo: integridad verificada. Archivo guardado como {saved.name}"
        except ArcanaError as exc:
            return False, f"{exc}. Mensaje eliminado."
        finally:
            file_service.delete_file(pending)

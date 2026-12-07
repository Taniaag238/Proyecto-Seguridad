# REF-007
import hmac
from dataclasses import replace
from src.crypto.key_manager import derive_keys
from src.utils.exceptions import IntegrityError


# REF-008
def metadata_tag(packet, password):
    _, key = derive_keys(password, b"ARCANA/metadata/v2")
    return hmac.digest(key, replace(packet, metadata_tag=b"").pack(), "sha256")


# REF-009
def validate_metadata(packet, password):
    if not hmac.compare_digest(packet.metadata_tag, metadata_tag(packet, password)):
        raise IntegrityError("Vulneración: autenticación de metadatos incorrecta")

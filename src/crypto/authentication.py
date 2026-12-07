"""Autenticación de metadatos con una llave derivada independiente."""
import hmac
from dataclasses import replace
from src.crypto.key_manager import derive_keys
from src.utils.exceptions import IntegrityError


def metadata_tag(packet, password):
    _, key = derive_keys(password, b"ARCANA/metadata/v2")
    return hmac.digest(key, replace(packet, metadata_tag=b"").pack(), "sha256")


def validate_metadata(packet, password):
    if not hmac.compare_digest(packet.metadata_tag, metadata_tag(packet, password)):
        raise IntegrityError("Vulneración: autenticación de metadatos incorrecta")

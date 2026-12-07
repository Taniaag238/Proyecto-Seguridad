"""Datos de la contraparte obtenidos al conectar."""
from dataclasses import dataclass


@dataclass
class PeerInfo:
    host: str
    port: int
    mac: str
    public_key: object  # llave pública RSA o EC del receptor

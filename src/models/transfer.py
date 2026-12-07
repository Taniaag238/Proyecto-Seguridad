# REF-035
from dataclasses import dataclass


@dataclass
class PeerInfo:
    host: str
    port: int
    mac: str
    # REF-036
    public_key: object

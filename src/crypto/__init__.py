"""Paquete crypto: registro de algoritmos disponibles."""
from src.crypto import aes_cipher, camellia_cipher, ecc_cipher, rsa_cipher
from src.models.packet import ASYM_ECC, ASYM_RSA, SYM_AES, SYM_CAMELLIA

SYMMETRIC = {SYM_CAMELLIA: camellia_cipher, SYM_AES: aes_cipher}
ASYMMETRIC = {ASYM_RSA: rsa_cipher, ASYM_ECC: ecc_cipher}

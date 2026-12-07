"""Excepciones propias de CipherLink."""


class CipherLinkError(Exception):
    """Error base de la aplicación."""


class IntegrityError(CipherLinkError):
    """Un hash o una etiqueta de autenticación no coincide: dato alterado."""


class DecryptionError(CipherLinkError):
    """No fue posible descifrar (llave incorrecta o formato inválido)."""


class KeyFormatError(CipherLinkError):
    """Llave con formato o tipo no válido."""


class ProtocolError(CipherLinkError):
    """Trama o paquete malformado."""


class ConnectionClosed(ProtocolError):
    """La contraparte cerró la conexión."""


class NetworkError(CipherLinkError):
    """Fallo de conexión o de tiempo de espera."""


class MacResolutionError(CipherLinkError):
    """No fue posible obtener la MAC de la contraparte."""

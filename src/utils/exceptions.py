"""Excepciones propias de Arcana."""


class ArcanaError(Exception):
    """Error base de la aplicación."""


class IntegrityError(ArcanaError):
    """Un hash o una etiqueta de autenticación no coincide: dato alterado."""


class DecryptionError(ArcanaError):
    """No fue posible descifrar (llave incorrecta o formato inválido)."""


class KeyFormatError(ArcanaError):
    """Llave con formato o tipo no válido."""


class ProtocolError(ArcanaError):
    """Trama o paquete malformado."""


class ConnectionClosed(ProtocolError):
    """La contraparte cerró la conexión."""


class NetworkError(ArcanaError):
    """Fallo de conexión o de tiempo de espera."""


class MacResolutionError(ArcanaError):
    """No fue posible obtener la MAC de la contraparte."""

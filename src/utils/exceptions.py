# REF-089


class ArcanaError(Exception):
    # REF-090
    pass


class IntegrityError(ArcanaError):
    # REF-091
    pass


class DecryptionError(ArcanaError):
    # REF-092
    pass


class KeyFormatError(ArcanaError):
    # REF-093
    pass


class ProtocolError(ArcanaError):
    # REF-094
    pass


class ConnectionClosed(ProtocolError):
    # REF-095
    pass


class NetworkError(ArcanaError):
    # REF-096
    pass


class MacResolutionError(ArcanaError):
    # REF-097
    pass

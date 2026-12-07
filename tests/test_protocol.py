import socket
import struct

import pytest

from src.models.packet import ASYM_ECC, ASYM_RSA, SYM_AES, SYM_CAMELLIA, TransferPacket, safe_filename
from src.network import protocol as p
from src.utils.exceptions import ConnectionClosed, ProtocolError


def make_packet(**kw):
    base = dict(
        sym_alg=SYM_CAMELLIA, asym_alg=ASYM_RSA, filename="doc.pdf",
        sha384_original=b"a" * 48, sha512_encrypted=b"b" * 64, blake2_password=b"c" * 64,
        encrypted_password=b"p" * 384, encrypted_message=b"m" * 1000,
    )
    base.update(kw)
    return TransferPacket(**base)


def test_packet_roundtrip():
    pkt = make_packet(sym_alg=SYM_AES, asym_alg=ASYM_ECC, filename="ñandú.txt")
    assert TransferPacket.unpack(pkt.pack()) == pkt


def test_packet_empty_message_ok():
    pkt = make_packet(encrypted_message=b"")
    assert TransferPacket.unpack(pkt.pack()) == pkt


def test_packet_truncated_and_trailing():
    data = make_packet().pack()
    for cut in (1, 10, len(data) - 1):
        with pytest.raises(ProtocolError):
            TransferPacket.unpack(data[:cut])
    with pytest.raises(ProtocolError):
        TransferPacket.unpack(data + b"x")


def test_packet_bad_algorithm_and_hash_length():
    data = bytearray(make_packet().pack())
    data[0] = 9
    with pytest.raises(ProtocolError):
        TransferPacket.unpack(bytes(data))
    with pytest.raises(ProtocolError):
        make_packet(sha384_original=b"x").pack()


def test_safe_filename_blocks_traversal():
    assert safe_filename("../../etc/passwd") == "passwd"
    assert safe_filename("C:\\Users\\x\\a.txt") == "a.txt"
    for bad in ("", "..", "a/.."):
        with pytest.raises(ProtocolError):
            safe_filename(bad)


def test_frame_roundtrip():
    a, b = socket.socketpair()
    with a, b:
        p.send_frame(a, p.TRANSFER, b"hola")
        assert p.recv_frame(b) == (p.TRANSFER, b"hola")


def test_frame_bad_magic_oversize_unknown_type():
    for header in (
        struct.pack(">4sBBI", b"XXXX", 1, 1, 0),
        struct.pack(">4sBBI", p.MAGIC, 1, 1, p.MAX_PAYLOAD + 1),
        struct.pack(">4sBBI", p.MAGIC, 1, 99, 0),
    ):
        a, b = socket.socketpair()
        with a, b:
            a.sendall(header)
            with pytest.raises(ProtocolError):
                p.recv_frame(b)


def test_frame_closed_vs_truncated():
    a, b = socket.socketpair()
    a.close()
    with b, pytest.raises(ConnectionClosed):
        p.recv_frame(b)
    a, b = socket.socketpair()
    a.sendall(struct.pack(">4sBBI", p.MAGIC, 1, 3, 100) + b"corto")
    a.close()
    with b, pytest.raises(ProtocolError) as e:
        p.recv_frame(b)
    assert not isinstance(e.value, ConnectionClosed)


def test_result_encoding():
    assert p.decode_result(p.encode_result(True, "listo")) == (True, "listo")
    assert p.decode_result(p.encode_result(False, "alterado")) == (False, "alterado")

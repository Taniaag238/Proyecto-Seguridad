import socket

import pytest

from src.models.packet import ASYM_ECC, ASYM_RSA
from src.network.client import SenderClient
from src.network.server import ReceiverServer
from src.utils.exceptions import NetworkError
from tests.test_protocol import make_packet


@pytest.fixture
def server():
    received = []

    def get_key(asym_id):
        if asym_id == ASYM_RSA:
            return b"PEM-RSA"
        raise KeyError(asym_id)

    def on_packet(pkt):
        received.append(pkt)
        return (pkt.filename != "malo.txt"), "listo" if pkt.filename != "malo.txt" else "vulnerado"

    srv = ReceiverServer(get_key, on_packet, host="127.0.0.1", port=0, timeout=2)
    srv.start()
    srv.received = received
    yield srv
    srv.stop()


def test_request_public_key(server):
    client = SenderClient("127.0.0.1", server.port, timeout=2)
    assert client.request_public_key(ASYM_RSA) == b"PEM-RSA"
    with pytest.raises(NetworkError):
        client.request_public_key(ASYM_ECC)


def test_send_packet_ok_and_rejected(server):
    client = SenderClient("127.0.0.1", server.port, timeout=2)
    pkt = make_packet()
    assert client.send_packet(pkt) == (True, "listo")
    assert server.received[0] == pkt
    assert client.send_packet(make_packet(filename="malo.txt")) == (False, "vulnerado")


def test_large_packet(server):
    client = SenderClient("127.0.0.1", server.port, timeout=5)
    pkt = make_packet(encrypted_message=b"z" * (20 * 1024 * 1024))
    assert client.send_packet(pkt)[0] is True
    assert server.received[-1].encrypted_message == pkt.encrypted_message


def test_server_survives_garbage(server):
    with socket.create_connection(("127.0.0.1", server.port), timeout=2) as s:
        s.sendall(b"basura" * 10)
    assert SenderClient("127.0.0.1", server.port, timeout=2).request_public_key(ASYM_RSA) == b"PEM-RSA"


def test_connection_refused():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with pytest.raises(NetworkError):
        SenderClient("127.0.0.1", port, timeout=1).request_public_key(ASYM_RSA)

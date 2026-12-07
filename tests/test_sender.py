import pytest

from src.crypto import hash_service as h
from src.crypto.key_manager import generate_ecc_keypair, generate_rsa_keypair
from src.models.packet import ASYM_ECC, ASYM_RSA, SYM_AES, SYM_CAMELLIA
from src.network.server import ReceiverServer
from src.services.receiver_service import ReceiverService
from src.services.sender_service import SenderService
from src.utils.exceptions import NetworkError


@pytest.fixture(scope="module")
def keys():
    return {ASYM_RSA: generate_rsa_keypair(), ASYM_ECC: generate_ecc_keypair()}


@pytest.fixture
def live(tmp_path, keys):
    rx = ReceiverService(tmp_path / "inbox", keys)
    srv = ReceiverServer(rx.get_public_key, rx.handle_packet, host="127.0.0.1", port=0, timeout=3)
    srv.start()
    yield rx, srv
    srv.stop()


def test_packet_hashes_follow_spec(keys):
    from src.models.transfer import PeerInfo

    peer = PeerInfo("127.0.0.1", 0, "AA:BB:CC:DD:EE:FF", keys[ASYM_RSA].public_key())
    data = b"mensaje"
    pkt = SenderService().build_packet("m.txt", data, peer)
    assert pkt.sha384_original == h.sha384(data)
    assert pkt.sha512_encrypted == h.sha512(pkt.encrypted_message)
    assert pkt.blake2_password == h.blake2b(pkt.encrypted_password)
    assert data not in pkt.encrypted_message


@pytest.mark.parametrize("sym", [SYM_CAMELLIA, SYM_AES])
@pytest.mark.parametrize("asym", [ASYM_RSA, ASYM_ECC])
def test_end_to_end_over_tcp(live, sym, asym):
    rx, srv = live
    svc = SenderService(sym, asym)
    peer = svc.connect("127.0.0.1", srv.port)
    assert len(peer.mac.split(":")) == 6
    ok, msg = svc.send(peer, "reporte.pdf", b"%PDF contenido real" * 1000)
    assert ok and "Sistema listo" in msg
    assert (rx.inbox / "reporte.pdf").read_bytes() == b"%PDF contenido real" * 1000
    (rx.inbox / "reporte.pdf").unlink()


def test_connect_unreachable():
    with pytest.raises(NetworkError):
        SenderService().connect("127.0.0.1", 1)


@pytest.mark.parametrize(
    "mode, expected",
    [("password", "Blake2"), ("message", "SHA-512"), ("original", "SHA-384")],
)
def test_tamper_modes_are_detected(live, mode, expected):
    from src.network.client import SenderClient
    from src.services.sender_service import tamper_packet

    rx, srv = live
    svc = SenderService()
    peer = svc.connect("127.0.0.1", srv.port)
    packet = tamper_packet(svc.build_packet("x.txt", b"contenido", peer), mode)
    ok, msg = SenderClient(peer.host, peer.port).send_packet(packet)
    assert not ok and expected in msg and "eliminado" in msg
    assert [p for p in rx.inbox.rglob("*") if p.is_file()] == []


def test_tamper_unknown_mode():
    from src.models.packet import TransferPacket
    from src.services.sender_service import tamper_packet

    pkt = TransferPacket(1, 1, "a", b"a" * 48, b"b" * 64, b"c" * 64, b"p", b"m")
    with pytest.raises(ValueError):
        tamper_packet(pkt, "otro")

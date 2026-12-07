import dataclasses

import pytest

from src.crypto import hash_service as h
from src.crypto.key_manager import generate_ecc_keypair, generate_rsa_keypair
from src.models.packet import ASYM_ECC, ASYM_RSA, SYM_AES, SYM_CAMELLIA
from src.models.transfer import PeerInfo
from src.services.receiver_service import ReceiverService
from src.services.sender_service import SenderService

DATA = b"contenido confidencial \x00\xff" * 100


@pytest.fixture(scope="module")
def keys():
    return {ASYM_RSA: generate_rsa_keypair(), ASYM_ECC: generate_ecc_keypair()}


@pytest.fixture
def rx(tmp_path, keys):
    return ReceiverService(tmp_path / "inbox", keys)


def build(rx, sym=SYM_CAMELLIA, asym=ASYM_RSA, data=DATA):
    peer = PeerInfo("127.0.0.1", 0, "AA:BB:CC:DD:EE:FF", rx.private_keys[asym].public_key())
    return SenderService(sym, asym).build_packet("doc.bin", data, peer)


def leftovers(rx):
    return [p for p in rx.inbox.rglob("*") if p.is_file()]


@pytest.mark.parametrize("sym", [SYM_CAMELLIA, SYM_AES])
@pytest.mark.parametrize("asym", [ASYM_RSA, ASYM_ECC])
def test_all_four_combinations(rx, sym, asym):
    ok, msg = rx.handle_packet(build(rx, sym, asym))
    assert ok and "Sistema listo" in msg
    files = leftovers(rx)
    assert [f.name for f in files] == ["doc.bin"] and files[0].read_bytes() == DATA


def test_blake2_tamper_password(rx):
    pkt = build(rx)
    bad = dataclasses.replace(pkt, encrypted_password=pkt.encrypted_password[:-1] + b"\x00")
    ok, msg = rx.handle_packet(bad)
    assert not ok and "Blake2" in msg and "alterada" in msg
    assert leftovers(rx) == []


def test_password_tampered_with_blake2_recomputed(rx):
    pkt = build(rx)
    enc = bytearray(pkt.encrypted_password)
    enc[10] ^= 1
    bad = dataclasses.replace(pkt, encrypted_password=bytes(enc), blake2_password=h.blake2b(bytes(enc)))
    ok, msg = rx.handle_packet(bad)
    assert not ok and leftovers(rx) == []


def test_sha512_tamper_message(rx):
    pkt = build(rx)
    enc = bytearray(pkt.encrypted_message)
    enc[20] ^= 1
    ok, msg = rx.handle_packet(dataclasses.replace(pkt, encrypted_message=bytes(enc)))
    assert not ok and "SHA-512" in msg and leftovers(rx) == []


def test_message_tampered_with_sha512_recomputed(rx):
    pkt = build(rx)
    enc = bytearray(pkt.encrypted_message)
    enc[20] ^= 1
    bad = dataclasses.replace(pkt, encrypted_message=bytes(enc), sha512_encrypted=h.sha512(bytes(enc)))
    ok, msg = rx.handle_packet(bad)
    assert not ok and leftovers(rx) == []


def test_sha384_tamper_original_hash(rx):
    pkt = build(rx)
    ok, msg = rx.handle_packet(dataclasses.replace(pkt, sha384_original=b"\x00" * 48))
    assert not ok and "SHA-384" in msg and "Vulneración" in msg
    assert leftovers(rx) == []


def test_wrong_receiver_key(tmp_path, rx):
    pkt = build(rx)
    other = ReceiverService(tmp_path / "otro", {ASYM_RSA: generate_rsa_keypair(2048), ASYM_ECC: generate_ecc_keypair()})
    ok, _ = other.handle_packet(pkt)
    assert not ok and leftovers(other) == []


def test_public_key_served(rx):
    assert rx.get_public_key(ASYM_RSA).startswith(b"-----BEGIN PUBLIC KEY-----")


def test_metadata_filename_tamper(rx):
    pkt = build(rx)
    ok, msg = rx.handle_packet(dataclasses.replace(pkt, filename='otro.bin'))
    assert not ok and 'metadatos' in msg and leftovers(rx) == []


def test_missing_metadata_tag(rx):
    ok, msg = rx.handle_packet(dataclasses.replace(build(rx), metadata_tag=b''))
    assert not ok and 'metadatos' in msg and leftovers(rx) == []

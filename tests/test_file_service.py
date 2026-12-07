import pytest

from src.services import file_service as fs
from src.utils.exceptions import CipherLinkError


def test_read_file_any_extension(tmp_path):
    p = tmp_path / "foto.xyz"
    p.write_bytes(b"\x00\x01binario")
    assert fs.read_file(p) == ("foto.xyz", b"\x00\x01binario")


def test_read_missing_and_too_large(tmp_path, monkeypatch):
    with pytest.raises(CipherLinkError):
        fs.read_file(tmp_path / "no.txt")
    p = tmp_path / "a.bin"
    p.write_bytes(b"xx")
    monkeypatch.setattr(fs, "MAX_FILE_BYTES", 1)
    with pytest.raises(CipherLinkError):
        fs.read_file(p)


def test_text_to_message():
    assert fs.text_to_message("hola ñ") == ("mensaje.txt", "hola ñ".encode())
    with pytest.raises(CipherLinkError):
        fs.text_to_message("   ")


def test_save_received_never_overwrites(tmp_path):
    a = fs.save_received(tmp_path, "x.txt", b"1")
    b = fs.save_received(tmp_path, "x.txt", b"2")
    assert a.name == "x.txt" and b.name == "x (1).txt"
    assert a.read_bytes() == b"1"


def test_save_received_blocks_traversal(tmp_path):
    p = fs.save_received(tmp_path / "in", "../../evil.txt", b"x")
    assert p.parent == tmp_path / "in"

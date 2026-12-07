import os
import socket
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from src.ui.main_window import MainWindow  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def wait_for(app, cond, timeout=40):
    end = time.time() + timeout
    while time.time() < end:
        app.processEvents()
        if cond():
            return True
        time.sleep(0.02)
    return False


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_window_builds(app, tmp_path):
    win = MainWindow(tmp_path)
    assert win.windowTitle() == "ARCANA"
    assert not win.sender.send_button.isEnabled()
    win.close()


def test_connect_requires_ip(app, tmp_path):
    win = MainWindow(tmp_path)
    win.connection.button.click()
    assert "IP" in win.connection.status.text()
    win.close()


def test_end_to_end_text_and_tamper_free_flow(app, tmp_path):
    win = MainWindow(tmp_path / "inbox")
    port = free_port()
    win.receiver.port.setValue(port)
    win.receiver.button.click()
    assert wait_for(app, lambda: win.receiver._server is not None)

    win.connection.ip.setText("127.0.0.1")
    win.connection.port.setValue(port)
    win.connection.button.click()
    assert wait_for(app, lambda: win.connection.confirm.isEnabled())
    win.connection.confirm.click()
    assert win.sender.send_button.isEnabled()
    assert win.connection.mac.text() != "—"
    assert "RSA" in win.connection.key_info.text()

    win.sender.text.setPlainText("hola desde la interfaz")
    win.sender.send_button.click()
    assert wait_for(app, lambda: "Sistema listo" in win.receiver.result.text())
    assert wait_for(app, lambda: "SHA-384" in win.sender.log.toPlainText())
    assert (tmp_path / "inbox" / "mensaje.txt").read_text() == "hola desde la interfaz"

    win.receiver.button.click()  # detener
    assert win.receiver._server is None
    win.close()


def test_file_mode_without_selection(app, tmp_path):
    win = MainWindow(tmp_path)
    win.sender.mode_file.setChecked(True)
    win.sender._peer = object()
    win.sender._send()
    assert "archivo" in win.sender.status.text().lower()
    win.close()


def test_tamper_from_ui_is_rejected_and_resets(app, tmp_path):
    win = MainWindow(tmp_path / "inbox")
    port = free_port()
    win.receiver.port.setValue(port)
    win.receiver.button.click()
    assert wait_for(app, lambda: win.receiver._server is not None)
    win.connection.ip.setText("127.0.0.1")
    win.connection.port.setValue(port)
    win.connection.button.click()
    assert wait_for(app, lambda: win.connection.confirm.isEnabled())
    win.connection.confirm.click()
    assert win.sender.send_button.isEnabled()

    win.sender.text.setPlainText("mensaje que sera alterado")
    win.sender.tamper.setCurrentIndex(3)  # hash SHA-384 original
    win.sender.send_button.click()
    assert wait_for(app, lambda: "Vulneración" in win.receiver.result.text())
    assert wait_for(app, lambda: "ALTERACIÓN SIMULADA" in win.sender.log.toPlainText())
    assert win.sender.tamper.currentIndex() == 0
    assert not (tmp_path / "inbox" / "mensaje.txt").exists()
    win.receiver.button.click()
    win.close()

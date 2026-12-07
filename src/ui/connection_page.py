from src.ui.common import button_icon
"""Conexión: IP del receptor, captura de su MAC y solicitud de su llave pública."""
from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QComboBox, QFormLayout, QLabel, QLineEdit, QPlainTextEdit, QPushButton, QSpinBox, QVBoxLayout, QSizePolicy, QLayout, QWidget,
)

from src.crypto.key_manager import public_pem, fingerprint
from src.models.packet import ASYM_ECC, ASYM_NAMES, ASYM_RSA
from src.services.sender_service import SenderService
from src.ui.common import HEADING, Worker, describe_key, set_status
from src.utils.config import DEFAULT_PORT


class ConnectionPage(QWidget):
    peer_invalidated = Signal()
    peer_ready = Signal(object, object)  # (PeerInfo, SenderService)

    def __init__(self):
        super().__init__()
        title = QLabel("Conexión con el receptor")
        title.setStyleSheet(HEADING)
        self.ip = QLineEdit()
        self.ip.setPlaceholderText("Ej. 192.168.1.20")
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(DEFAULT_PORT)
        self.asym = QComboBox()
        for alg in (ASYM_RSA, ASYM_ECC):
            self.asym.addItem(ASYM_NAMES[alg], alg)
        self.button = QPushButton("Conectar y solicitar llave pública")
        button_icon(self.button, "key-dark")
        self.button.setObjectName("primary")
        self.confirm = QPushButton("Confirmar huella comparada con el receptor")
        self.confirm.setEnabled(False)
        self.confirm.clicked.connect(self._confirm_peer)
        self.fingerprint_label = QLabel("—")
        self.fingerprint_label.setWordWrap(True)
        self.fingerprint_label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Minimum)
        self.mac = QLabel("—")
        self.key_info = QLabel("—")
        self.key_pem = QPlainTextEdit()
        self.key_pem.setReadOnly(True)
        self.key_pem.setMinimumHeight(160)
        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.status.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Minimum)

        form = QFormLayout()
        form.setSpacing(10)
        form.addRow("IP del receptor:", self.ip)
        form.addRow("Puerto:", self.port)
        form.addRow("Cifrado asimétrico:", self.asym)
        form.addRow("MAC del receptor:", self.mac)
        form.addRow("Llave pública recibida:", self.key_info)
        layout = QVBoxLayout(self)
        layout.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        layout.setContentsMargins(8, 8, 12, 8)
        layout.setSpacing(10)
        subtitle = QLabel("Configura el destino y solicita su llave pública.")
        subtitle.setObjectName("muted")
        layout.addWidget(title)
        layout.addWidget(subtitle)
        layout.addLayout(form)
        layout.addWidget(self.button)
        layout.addWidget(self.status)
        layout.addWidget(QLabel("Huella SHA-256 · compara por un canal confiable"))
        layout.addWidget(self.fingerprint_label)
        layout.addWidget(self.confirm)
        layout.addWidget(QLabel("Llave pública · formato PEM"))
        layout.addWidget(self.key_pem, 1)
        self.button.clicked.connect(self._connect)
        self._service = None
        self._worker = None

    def _connect(self):
        self.peer_invalidated.emit()
        self.confirm.setEnabled(False)
        self.fingerprint_label.setText("—")
        host = self.ip.text().strip()
        if not host:
            set_status(self.status, "Escribe la IP del receptor", False)
            return
        service = SenderService(asym_alg=self.asym.currentData())
        port = self.port.value()
        self._service = service
        self.button.setEnabled(False)
        set_status(self.status, "Conectando…", None)
        self._worker = Worker(lambda: service.connect(host, port))
        self._worker.succeeded.connect(self._on_connected)
        self._worker.failed.connect(self._on_failed)
        self._worker.start()

    def _on_connected(self, peer):
        self.mac.setText(peer.mac)
        self.key_info.setText(describe_key(peer.public_key))
        self.key_pem.setPlainText(public_pem(peer.public_key).decode())
        set_status(self.status, f"Conectado con {peer.host}:{peer.port}", True)
        self.button.setEnabled(True)
        self._pending_peer = peer
        self.fingerprint_label.setText(fingerprint(peer.public_key))
        self.confirm.setEnabled(True)
        set_status(self.status, "Compara la huella con el receptor antes de confirmar.", None)

    def _confirm_peer(self):
        self.confirm.setEnabled(False)
        self.peer_ready.emit(self._pending_peer, self._service)
        set_status(self.status, "Huella confirmada por el usuario.", True)

    def _on_failed(self, message: str):
        set_status(self.status, message, False)
        self.button.setEnabled(True)

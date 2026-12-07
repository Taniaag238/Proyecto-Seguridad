from src.ui.common import button_icon
"""Enviar: captura de mensaje o archivo, cifrado y envío."""
from PySide6.QtWidgets import (
    QComboBox, QFileDialog, QFormLayout, QLabel, QPlainTextEdit, QPushButton, QRadioButton, QProgressBar, QVBoxLayout, QSizePolicy, QLayout, QWidget,
)

from src.models.packet import SYM_AES, SYM_CAMELLIA, SYM_NAMES, ASYM_NAMES
from src.network.client import SenderClient
from src.services import file_service
from src.services.sender_service import TAMPER_MODES, tamper_packet
from src.ui.common import HEADING, Worker, describe_key, set_status
from src.utils.exceptions import ArcanaError


class SenderPage(QWidget):
    def __init__(self):
        super().__init__()
        title = QLabel("Enviar")
        title.setStyleSheet(HEADING)
        self.peer_label = QLabel("Sin conexión: primero conecta con el receptor en la pestaña Conexión.")
        self.peer_label.setWordWrap(True)
        self.peer_label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Minimum)
        self.peer_label.setObjectName("info")
        self.mode_text = QRadioButton("Escribir un mensaje")
        self.mode_file = QRadioButton("Elegir un archivo (cualquier extensión)")
        self.mode_text.setChecked(True)
        self.text = QPlainTextEdit()
        self.text.setMinimumHeight(100)
        self.text.setMaximumHeight(125)
        self.text.setPlaceholderText("Escribe aquí el mensaje…")
        self.choose = QPushButton("Elegir archivo…")
        button_icon(self.choose, "folder")
        self.file_label = QLabel("Ningún archivo seleccionado")
        self.file_label.setWordWrap(True)
        self.file_label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Minimum)
        self.file_label.setObjectName("muted")
        self.sym = QComboBox()
        for alg in (SYM_CAMELLIA, SYM_AES):
            self.sym.addItem(SYM_NAMES[alg], alg)
        self.tamper = QComboBox()
        self.tamper.addItem("Ninguna (envío normal)", None)
        for mode, label in TAMPER_MODES.items():
            self.tamper.addItem(label, mode)
        self.send_button = QPushButton("Cifrar y enviar")
        button_icon(self.send_button, "send-dark")
        self.send_button.setObjectName("primary")
        self.send_button.setEnabled(False)
        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.status.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Minimum)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(150)

        form = QFormLayout()
        form.setSpacing(10)
        form.addRow("Cifrado simétrico:", self.sym)
        form.addRow("Simular alteración (demo):", self.tamper)
        layout = QVBoxLayout(self)
        layout.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        layout.setContentsMargins(8, 8, 12, 8)
        layout.setSpacing(10)
        subtitle = QLabel("Protege mensajes y archivos antes de transferirlos.")
        subtitle.setObjectName("muted")
        for w in (title, subtitle, self.peer_label, self.mode_text, self.text, self.mode_file, self.choose, self.file_label):
            layout.addWidget(w)
        layout.addLayout(form)
        layout.addWidget(self.send_button)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.hide()
        layout.addWidget(self.progress)
        layout.addWidget(self.status)
        layout.addWidget(QLabel("Registro de transferencia"))
        layout.addWidget(self.log, 1)

        self._peer = None
        self._service = None
        self._file_path = None
        self._worker = None
        self.mode_text.toggled.connect(self._update_mode)
        self.choose.clicked.connect(self._choose_file)
        self.send_button.clicked.connect(self._send)
        self._update_mode()

    def clear_peer(self):
        self._peer = self._service = None
        self.send_button.setEnabled(False)
        self.peer_label.setText("Sin conexión confirmada.")

    def set_peer(self, peer, service):
        self._peer, self._service = peer, service
        self.peer_label.setText(
            f"Destino: {peer.host}:{peer.port} | MAC {peer.mac} | "
            f"{ASYM_NAMES[service.asym_alg]}: {describe_key(peer.public_key)}"
        )
        self.send_button.setEnabled(True)

    def _update_mode(self):
        text_mode = self.mode_text.isChecked()
        self.text.setEnabled(text_mode)
        self.choose.setEnabled(not text_mode)

    def _choose_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Elegir archivo")
        if path:
            self._file_path = path
            self.file_label.setText(path)

    def _send(self):
        try:
            if self.mode_text.isChecked():
                filename, data = file_service.text_to_message(self.text.toPlainText())
            elif self._file_path:
                filename, data = file_service.read_file(self._file_path)
            else:
                raise ArcanaError("Elige un archivo")
        except ArcanaError as exc:
            set_status(self.status, str(exc), False)
            return

        service, peer = self._service, self._peer
        service.sym_alg = self.sym.currentData()
        tamper = self.tamper.currentData()

        def job():
            packet = service.build_packet(filename, data, peer)
            if tamper:
                packet = tamper_packet(packet, tamper)
            ok, message = SenderClient(peer.host, peer.port).send_packet(packet)
            return packet, len(data), ok, message, tamper

        self.send_button.setEnabled(False)
        self.progress.show()
        set_status(self.status, "Cifrando y enviando…", None)
        self._worker = Worker(job)
        self._worker.succeeded.connect(self._on_done)
        self._worker.failed.connect(self._on_failed)
        self._worker.start()

    def _on_done(self, result):
        self.progress.hide()
        packet, size, ok, message, tamper = result
        note = f"ALTERACIÓN SIMULADA: {TAMPER_MODES[tamper]}\n" if tamper else ""
        self.log.appendPlainText(
            f"{note}Enviado: {packet.filename} ({size} bytes)\n"
            f"Cifrado: {SYM_NAMES[packet.sym_alg]} + {ASYM_NAMES[packet.asym_alg]}\n"
            f"SHA-384 del original: {packet.sha384_original.hex()}\n"
            f"SHA-512 del mensaje cifrado: {packet.sha512_encrypted.hex()}\n"
            f"Blake2 del password cifrado: {packet.blake2_password.hex()}\n"
            f"Respuesta del receptor: {message}\n"
        )
        if ok:
            summary = (f"TRANSFERENCIA EXITOSA\nArchivo: {packet.filename} · {size / 1024:,.2f} KB\n"
                       "El receptor confirmó el descifrado, la integridad y el guardado.\n"
                       f"{message}")
        else:
            summary = f"TRANSFERENCIA RECHAZADA\n{message}"
        set_status(self.status, summary, ok, size=16)
        self.tamper.setCurrentIndex(0)  # evita enviar alterado por descuido
        self.send_button.setEnabled(self._peer is not None)

    def _on_failed(self, message: str):
        self.progress.hide()
        set_status(self.status, message, False)
        self.log.appendPlainText(message)
        self.tamper.setCurrentIndex(0)
        self.send_button.setEnabled(True)

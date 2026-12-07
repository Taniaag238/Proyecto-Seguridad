
"""Recibir: servidor TCP, validaciones y resultado."""

from pathlib import Path

from PySide6.QtCore import Signal, QUrl, QTimer
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QFormLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from src.models.packet import ASYM_NAMES, SYM_NAMES
from src.network.server import ReceiverServer
from src.network.local_addresses import recommended_ip
from src.services.receiver_service import ReceiverService
from src.ui.common import HEADING, Worker, set_status, button_icon
from src.utils.config import DEFAULT_PORT


class ReceiverPage(QWidget):
    _event = Signal(str, object)

    def __init__(self, inbox="received"):
        super().__init__()

        self._inbox = Path(inbox)
        self._server = None
        self._worker = None
        self._last_file = None
        self._primary_ip = ""

        # Encabezado
        title = QLabel("Recibir")
        title.setStyleSheet(HEADING)

        subtitle = QLabel(
            "Inicia el servidor y supervisa las transferencias entrantes."
        )
        subtitle.setObjectName("muted")

        # Configuración del puerto
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(DEFAULT_PORT)

        # Dirección IP recomendada
        self.ips = QLabel("Detectando dirección IP…")
        self.ips.setWordWrap(True)
        self.ips.setStyleSheet("""
            QLabel {
                color: #67DCD0;
                font-size: 24px;
                font-weight: bold;
            }
        """)

        # Botón para copiar la dirección IP
        self.copy_ip = QPushButton("Copiar IP")
        self.copy_ip.clicked.connect(self._copy_ip)

        self.ip_hint = QLabel()
        self.ip_hint.setWordWrap(True)
        self.ip_hint.setObjectName("muted")

        # Control del servidor
        self.button = QPushButton("Iniciar servidor")
        button_icon(self.button, "power-dark")
        self.button.setObjectName("primary")

        self.state = QLabel("Servidor detenido")
        self.state.setWordWrap(True)
        self.state.setObjectName("info")

        # Resultado de la recepción
        self.result = QLabel("Esperando mensajes…")
        self.result.setWordWrap(True)

        # Registro de recepción
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)

        # Formulario de conexión
        form = QFormLayout()
        form.setSpacing(10)

        ip_row = QHBoxLayout()
        ip_row.addWidget(self.ips, 1)
        ip_row.addWidget(self.copy_ip)

        ip_container = QVBoxLayout()
        ip_container.setSpacing(4)
        ip_container.addLayout(ip_row)
        ip_container.addWidget(self.ip_hint)

        form.addRow("IP recomendada:", ip_container)
        form.addRow("Puerto:", self.port)

        # Diseño principal
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 12, 8)
        layout.setSpacing(10)

        layout.addWidget(title)
        layout.addWidget(subtitle)
        layout.addLayout(form)
        layout.addWidget(self.button)
        layout.addWidget(self.state)
        layout.addWidget(self.result)

        # Botones de acceso a los archivos recibidos
        self.open_file = QPushButton("Abrir archivo recibido")
        self.open_folder = QPushButton("Abrir carpeta de recepción")

        self.open_file.setEnabled(False)
        self.open_folder.setEnabled(False)

        self.open_file.clicked.connect(
            lambda: self._open_path(self._last_file)
        )

        self.open_folder.clicked.connect(
            lambda: self._open_path(self._inbox)
        )

        layout.addWidget(self.open_file)
        layout.addWidget(self.open_folder)
        layout.addWidget(QLabel("Registro de recepción"))
        layout.addWidget(self.log, 1)

        # Conexión de señales
        self.button.clicked.connect(self._toggle)
        self._event.connect(self._show_event)

        # Detección automática de IP
        self._refresh_ips()

        self.ip_timer = QTimer(self)
        self.ip_timer.timeout.connect(self._refresh_ips)
        self.ip_timer.start(5000)

    def _refresh_ips(self):
        """Actualiza automáticamente la dirección IP recomendada."""

        primary = recommended_ip()
        self._primary_ip = primary

        self.ips.setText(
            primary or "Sin IP disponible"
        )

        self.copy_ip.setEnabled(bool(primary))

        self.ip_hint.setText(
            "Comparte esta IP con el emisor de la misma red."
            if primary
            else "Comprueba tu conexión a la red."
        )

    def _copy_ip(self):
        """Copia la dirección IP al portapapeles."""

        if self._primary_ip:
            QApplication.clipboard().setText(
                self._primary_ip
            )

            self.copy_ip.setText("IP copiada")

            QTimer.singleShot(
                2000,
                lambda: self.copy_ip.setText("Copiar IP")
            )

    def _toggle(self):
        """Inicia o detiene el servidor receptor."""

        if self._server:
            self.shutdown()

            self.button.setText("Iniciar servidor")
            self.port.setEnabled(True)
            self.state.setText("Servidor detenido")

            return

        port = self.port.value()
        inbox = self._inbox

        self.button.setEnabled(False)
        self.state.setText("Generando llaves…")

        self._worker = Worker(
            lambda: ReceiverService(inbox)
        )

        self._worker.succeeded.connect(
            lambda service: self._start_server(service, port)
        )

        self._worker.failed.connect(self._start_failed)
        self._worker.start()

    def _start_server(self, service, port: int):
        """Inicia el servidor TCP."""

        try:
            server = ReceiverServer(
                service.get_public_key,
                lambda pkt: self._handle(service, pkt),
                host="0.0.0.0",
                port=port,
            )

        except OSError as exc:
            self._start_failed(
                f"No se pudo usar el puerto {port}: {exc}"
            )
            return

        server.start()
        self._server = server

        self.state.setText(
            f"Escuchando en el puerto {port}. "
            f"Guardado en: {self._inbox.resolve()}"
        )

        self.button.setText("Detener servidor")
        self.button.setEnabled(True)
        self.port.setEnabled(False)

    def _start_failed(self, message: str):
        """Muestra los errores al iniciar el servidor."""

        self.state.setText("Servidor detenido")
        set_status(self.result, message, False)
        self.button.setEnabled(True)

    def _handle(self, service, packet):
        """Procesa los paquetes recibidos desde el servidor."""

        self._event.emit(
            f"Paquete recibido: {packet.filename} "
            f"({len(packet.encrypted_message)} bytes cifrados, "
            f"{SYM_NAMES[packet.sym_alg]} + "
            f"{ASYM_NAMES[packet.asym_alg]})",
            None,
        )

        ok, message = service.handle_packet(packet)

        self._event.emit(message, ok)

        return ok, message

    def _show_event(self, text: str, ok):
        """Muestra los resultados de la recepción."""

        self.log.appendPlainText(text)

        if ok is True:

            prefix = (
                "Sistema listo: integridad verificada. "
                "Archivo guardado como "
            )

            name = (
                text[len(prefix):]
                if text.startswith(prefix)
                else ""
            )

            self._last_file = (
                self._inbox / name
                if name and Path(name).name == name
                else None
            )

            self.open_file.setEnabled(
                self._last_file is not None
                and self._last_file.is_file()
            )

            self.open_folder.setEnabled(
                self._inbox.is_dir()
            )

            summary = (
                "ARCHIVO RECIBIDO CORRECTAMENTE\n"
                "Sistema listo: integridad verificada.\n"
                f"Archivo: {name}\n"
                f"Carpeta: {self._inbox.resolve()}\n"
                "BLAKE2b: contraseña cifrada válida · "
                "SHA-512: contenido cifrado válido\n"
                "SHA-384: contenido original recuperado "
                "sin alteraciones detectadas."
            )

            set_status(
                self.result,
                summary,
                True,
                size=16,
            )

            self.log.appendPlainText(
                "BLAKE2b, SHA-512 y SHA-384: "
                "validaciones correctas."
            )

        elif ok is False:

            self._last_file = None
            self.open_file.setEnabled(False)

            set_status(
                self.result,
                f"RECEPCIÓN RECHAZADA\n{text}",
                False,
                size=16,
            )

    def _open_path(self, path):
        """Abre un archivo o carpeta con la aplicación del sistema."""

        if (
            path is None
            or not path.exists()
            or not QDesktopServices.openUrl(
                QUrl.fromLocalFile(str(path.resolve()))
            )
        ):
            self.log.appendPlainText(
                "No se pudo abrir la ubicación o el archivo "
                "con la aplicación del sistema."
            )

    def shutdown(self):
        """Detiene el servidor receptor."""

        if self._server:
            self._server.stop()
            self._server = None

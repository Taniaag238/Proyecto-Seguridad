"""Utilidades compartidas por las páginas de la interfaz."""
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from pathlib import Path
from PySide6.QtCore import QThread, Signal, QSize, Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QLabel, QSizePolicy

from src.utils.exceptions import ArcanaError

HEADING = "font-size: 30px; font-weight: 700; color: #f1f5f9;"


class Worker(QThread):
    """Ejecuta una función bloqueante fuera del hilo de la interfaz."""

    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, fn, parent=None):
        super().__init__(parent)
        self._fn = fn

    def run(self):
        try:
            self.succeeded.emit(self._fn())
        except ArcanaError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:  # noqa: BLE001 - se informa al usuario sin cerrar la app
            self.failed.emit(f"Error inesperado: {exc}")


def set_status(label: QLabel, text: str, ok: bool | None, size: int | None = None) -> None:
    """ok=True verde, ok=False rojo, ok=None neutro."""
    color = {True: "#65e0b4", False: "#ff9b9b", None: ""}[ok]
    style = f"color: {color}; font-weight: bold;" if color else ""
    if size:
        style += f" font-size: {size}px;"
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setStyleSheet(style + (" background: #173a35; border: 1px solid #397d68; border-radius: 9px; padding: 12px;" if ok is True else " background: #382b38; border: 1px solid #80505b; border-radius: 9px; padding: 12px;" if ok is False else " padding: 8px;"))
    label.setWordWrap(True)
    label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Minimum)
    label.setText(text)
    label.updateGeometry()


def describe_key(key) -> str:
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA de {key.key_size} bits"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"ECC, curva {key.curve.name}"
    return "Llave desconocida"


def ui_icon(name):
    return QIcon(str(Path(__file__).resolve().parents[2] / "assets/icons" / (name + ".svg")))

def button_icon(button, name):
    button.setIcon(ui_icon(name))
    button.setIconSize(QSize(20, 20))

"""Lectura de mensajes/archivos y manejo de archivos recibidos."""
import os
import uuid
from pathlib import Path

from src.models.packet import safe_filename
from src.utils.config import MAX_FILE_BYTES
from src.utils.exceptions import ArcanaError


def read_file(path) -> tuple[str, bytes]:
    """Lee un archivo de cualquier extensión. Devuelve (nombre, contenido)."""
    p = Path(path)
    if not p.is_file():
        raise ArcanaError("El archivo no existe")
    if p.stat().st_size > MAX_FILE_BYTES:
        raise ArcanaError(f"El archivo excede el límite de {MAX_FILE_BYTES // (1024 * 1024)} MB")
    return p.name, p.read_bytes()


def text_to_message(text: str) -> tuple[str, bytes]:
    if not text.strip():
        raise ArcanaError("El mensaje está vacío")
    data = text.encode("utf-8")
    if len(data) > MAX_FILE_BYTES:
        raise ArcanaError("El mensaje excede el límite permitido")
    return "mensaje.txt", data


def write_pending(inbox, data: bytes) -> Path:
    """Guarda el mensaje cifrado recibido en una carpeta temporal."""
    folder = Path(inbox) / ".pendientes"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{uuid.uuid4().hex}.enc"
    try:
        path.write_bytes(data)
    except OSError:
        path.unlink(missing_ok=True)
        raise
    return path


def delete_file(path) -> None:
    if path is not None:
        Path(path).unlink(missing_ok=True)


def save_received(inbox, filename: str, data: bytes) -> Path:
    """Guarda el archivo descifrado sin sobrescribir uno existente."""
    folder = Path(inbox)
    folder.mkdir(parents=True, exist_ok=True)
    name = safe_filename(filename)
    stem, suffix = os.path.splitext(name)
    for n in range(1000):
        candidate = folder / (name if n == 0 else f"{stem} ({n}){suffix}")
        try:
            with candidate.open("xb") as f:
                try:
                    f.write(data)
                except OSError:
                    f.close()
                    candidate.unlink(missing_ok=True)
                    raise
            return candidate
        except FileExistsError:
            continue
    raise ArcanaError("No fue posible guardar el archivo")

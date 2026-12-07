# REF-056
import os
import uuid
from pathlib import Path

from src.models.packet import safe_filename
from src.utils.config import MAX_FILE_BYTES
from src.utils.exceptions import ArcanaError


def read_file(path) -> tuple[str, bytes]:
    # REF-057
    v_031 = Path(path)
    if not v_031.is_file():
        raise ArcanaError("El archivo no existe")
    if v_031.stat().st_size > MAX_FILE_BYTES:
        raise ArcanaError(f"El archivo excede el límite de {MAX_FILE_BYTES // (1024 * 1024)} MB")
    return v_031.name, v_031.read_bytes()


# REF-058
def text_to_message(text: str) -> tuple[str, bytes]:
    if not text.strip():
        raise ArcanaError("El mensaje está vacío")
    data = text.encode("utf-8")
    if len(data) > MAX_FILE_BYTES:
        raise ArcanaError("El mensaje excede el límite permitido")
    return "mensaje.txt", data


def write_pending(inbox, data: bytes) -> Path:
    # REF-059
    v_032 = Path(inbox) / ".pendientes"
    v_032.mkdir(parents=True, exist_ok=True)
    v_033 = v_032 / f"{uuid.uuid4().hex}.enc"
    try:
        v_033.write_bytes(data)
    except OSError:
        v_033.unlink(missing_ok=True)
        raise
    return v_033


def delete_file(path) -> None:
    if path is not None:
        Path(path).unlink(missing_ok=True)


def save_received(inbox, filename: str, data: bytes) -> Path:
    # REF-060
    v_034 = Path(inbox)
    v_034.mkdir(parents=True, exist_ok=True)
    name = safe_filename(filename)
    stem, suffix = os.path.splitext(name)
    for n in range(1000):
        v_035 = v_034 / (name if n == 0 else f"{stem} ({n}){suffix}")
        try:
            with v_035.open("xb") as f:
                try:
                    f.write(data)
                except OSError:
                    f.close()
                    v_035.unlink(missing_ok=True)
                    raise
            return v_035
        except FileExistsError:
            continue
    raise ArcanaError("No fue posible guardar el archivo")

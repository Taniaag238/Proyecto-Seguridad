"""Obtención de la MAC de la contraparte (misma red local, vía tabla ARP/vecinos)."""
import ipaddress
import re
import socket
import subprocess
import sys
import uuid

from src.utils.exceptions import MacResolutionError

_MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
_INVALID = {"00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"}


def normalize_mac(raw: str) -> str:
    return raw.replace("-", ":").upper()


def parse_neighbor_output(output: str, ip: str) -> str | None:
    """Busca la MAC de `ip` en la salida de `arp -a`, `arp -n` o `ip neigh`."""
    for line in output.splitlines():
        if ip in line.split():
            match = _MAC_RE.search(line)
            if match and normalize_mac(match.group()) not in _INVALID:
                return normalize_mac(match.group())
    return None


def _local_mac() -> str:
    node = f"{uuid.getnode():012X}"
    return ":".join(node[i : i + 2] for i in range(0, 12, 2))


def _is_local(addr: ipaddress._BaseAddress) -> bool:
    if addr.is_loopback:
        return True
    try:
        return str(addr) in socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        return False


def _run(cmd: list[str], timeout: float) -> str:
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def resolve_mac(ip: str, timeout: float = 3.0) -> str:
    """Devuelve la MAC en formato AA:BB:CC:DD:EE:FF o lanza MacResolutionError."""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError as exc:
        raise MacResolutionError("IP inválida") from exc
    if addr.version != 4:
        raise MacResolutionError("Solo se admite IPv4")
    ip = str(addr)
    if _is_local(addr):
        return _local_mac()

    windows = sys.platform.startswith("win")
    # Un ping llena la tabla ARP; su resultado no importa.
    _run(["ping", "-n", "1", "-w", "1000", ip] if windows else ["ping", "-c", "1", "-W", "1", ip], timeout)
    commands = (
        [["arp", "-a", ip]]
        if windows
        else [["ip", "neigh", "show", ip], ["arp", "-n", ip]]
    )
    for cmd in commands:
        mac = parse_neighbor_output(_run(cmd, timeout), ip)
        if mac:
            return mac
    raise MacResolutionError(
        "No se pudo obtener la MAC: el equipo debe estar en la misma red local y encendido"
    )

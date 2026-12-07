# REF-044
import ipaddress
import re
import socket
import subprocess
import sys
import uuid

from src.utils.exceptions import MacResolutionError

CT_013 = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
CT_014 = {"00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"}


def normalize_mac(raw: str) -> str:
    return raw.replace("-", ":").upper()


def parse_neighbor_output(output: str, ip: str) -> str | None:
    # REF-045
    for line in output.splitlines():
        if ip in line.split():
            match = CT_013.search(line)
            if match and normalize_mac(match.group()) not in CT_014:
                return normalize_mac(match.group())
    return None


def fn_005() -> str:
    node = f"{uuid.getnode():012X}"
    return ":".join(node[i : i + 2] for i in range(0, 12, 2))


def fn_006(addr: ipaddress._BaseAddress) -> bool:
    if addr.is_loopback:
        return True
    try:
        return str(addr) in socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        return False


def fn_007(cmd: list[str], timeout: float) -> str:
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def resolve_mac(ip: str, timeout: float = 3.0) -> str:
    # REF-046
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError as exc:
        raise MacResolutionError("IP inválida") from exc
    if addr.version != 4:
        raise MacResolutionError("Solo se admite IPv4")
    ip = str(addr)
    if fn_006(addr):
        return fn_005()

    v_024 = sys.platform.startswith("win")
    # REF-047
    fn_007(["ping", "-n", "1", "-w", "1000", ip] if v_024 else ["ping", "-c", "1", "-W", "1", ip], timeout)
    v_025 = (
        [["arp", "-a", ip]]
        if v_024
        else [["ip", "neigh", "show", ip], ["arp", "-n", ip]]
    )
    for cmd in v_025:
        mac = parse_neighbor_output(fn_007(cmd, timeout), ip)
        if mac:
            return mac
    raise MacResolutionError(
        "No se pudo obtener la MAC: el equipo debe estar en la misma red local y encendido"
    )

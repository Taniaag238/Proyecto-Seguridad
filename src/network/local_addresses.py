"""Selección orientativa de IPv4 para conexiones locales."""
import ipaddress
import socket


def usable_ip(value):
    try:
        ip = ipaddress.IPv4Address(value)
        return not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast)
    except ValueError:
        return False


def recommended_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(('8.8.8.8', 80))  # consulta la ruta, sin enviar datos
            ip = sock.getsockname()[0]
            return ip if usable_ip(ip) else ''
    except OSError:
        return ''


def local_ips():
    ips = []
    primary = recommended_ip()
    if primary:
        ips.append(primary)
    try:
        ips.extend(ip for ip in socket.gethostbyname_ex(socket.gethostname())[2] if usable_ip(ip))
    except OSError:
        pass
    return list(dict.fromkeys(ips))

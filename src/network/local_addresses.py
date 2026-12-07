# REF-042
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
            # REF-043
            sock.connect(('8.8.8.8', 80))
            ip = sock.getsockname()[0]
            return ip if usable_ip(ip) else ''
    except OSError:
        return ''


def local_ips():
    v_022 = []
    v_023 = recommended_ip()
    if v_023:
        v_022.append(v_023)
    try:
        v_022.extend(ip for ip in socket.gethostbyname_ex(socket.gethostname())[2] if usable_ip(ip))
    except OSError:
        pass
    return list(dict.fromkeys(v_022))

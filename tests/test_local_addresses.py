from src.network import local_addresses as addresses


def test_usable_ip():
    assert addresses.usable_ip('10.13.136.247')
    for ip in ('127.0.0.1', '169.254.1.2', '0.0.0.0', '224.0.0.1', 'invalid'):
        assert not addresses.usable_ip(ip)


def test_local_ips_order_and_duplicates(monkeypatch):
    monkeypatch.setattr(addresses, 'recommended_ip', lambda: '10.0.0.2')
    monkeypatch.setattr(addresses.socket, 'gethostbyname_ex', lambda _: ('host', [], ['192.168.56.1', '10.0.0.2', '127.0.0.1']))
    assert addresses.local_ips() == ['10.0.0.2', '192.168.56.1']


def test_no_preferred_route(monkeypatch):
    monkeypatch.setattr(addresses, 'recommended_ip', lambda: '')
    monkeypatch.setattr(addresses.socket, 'gethostbyname_ex', lambda _: ('host', [], ['192.168.1.2']))
    assert addresses.local_ips() == ['192.168.1.2']

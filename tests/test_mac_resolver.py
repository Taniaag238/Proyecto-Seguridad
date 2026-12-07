import re

import pytest

from src.network.mac_resolver import normalize_mac, parse_neighbor_output, resolve_mac
from src.utils.exceptions import MacResolutionError

WIN = """
Interface: 192.168.1.10 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.5           aa-bb-cc-dd-ee-0f     dynamic
  192.168.1.50          11-22-33-44-55-66     dynamic
"""
LINUX = "192.168.1.5 dev eth0 lladdr aa:bb:cc:dd:ee:0f REACHABLE\n"
ARP_N = "192.168.1.5 ether aa:bb:cc:dd:ee:0f C eth0\n"


@pytest.mark.parametrize("out", [WIN, LINUX, ARP_N])
def test_parse(out):
    assert parse_neighbor_output(out, "192.168.1.5") == "AA:BB:CC:DD:EE:0F"


def test_parse_no_substring_match_and_incomplete():
    assert parse_neighbor_output(WIN, "192.168.1.1") is None
    assert parse_neighbor_output("192.168.1.5 dev eth0 FAILED\n", "192.168.1.5") is None
    assert parse_neighbor_output("192.168.1.5 ff-ff-ff-ff-ff-ff static", "192.168.1.5") is None


def test_normalize():
    assert normalize_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"


def test_resolve_loopback_returns_local_mac():
    assert re.fullmatch(r"([0-9A-F]{2}:){5}[0-9A-F]{2}", resolve_mac("127.0.0.1"))


@pytest.mark.parametrize("bad", ["abc", "999.1.1.1", "::1", "1.1.1.1; rm -rf /"])
def test_resolve_invalid_ip(bad):
    with pytest.raises(MacResolutionError):
        resolve_mac(bad)

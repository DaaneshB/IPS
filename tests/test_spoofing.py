"""A forged source address must never be enough to get an address blocked."""
from __future__ import annotations

import pytest

scapy_all = pytest.importorskip("scapy.all")
from scapy.all import IP, TCP, UDP, Raw  # noqa: E402

from Handling import sniffer  # noqa: E402

ATTACK = b"GET /?q=1 union select 1 HTTP/1.1\r\n\r\n"


@pytest.fixture
def capture(monkeypatch):
    """Run packet_callback and record what the worker would have done."""
    queued = []
    monkeypatch.setattr(sniffer._packet_queue, "put_nowait", queued.append)
    return queued


@pytest.mark.parametrize("packet,proven", [
    (IP(src="192.0.2.53") / TCP(dport=80, flags="S") / Raw(ATTACK), False),
    (IP(src="192.0.2.53") / TCP(dport=80, flags="SA") / Raw(ATTACK), False),
    (IP(src="192.0.2.53") / TCP(dport=80, flags="") / Raw(ATTACK), False),
    (IP(src="192.0.2.53") / UDP(dport=80) / Raw(ATTACK), False),
    (IP(src="192.0.2.53") / TCP(dport=80, flags="PA") / Raw(ATTACK), True),
    (IP(src="192.0.2.53") / TCP(dport=80, flags="A") / Raw(ATTACK), True),
])
def test_only_an_established_tcp_source_is_blockable(capture, packet, proven):
    sniffer.packet_callback(packet)
    assert len(capture) == 1, "still inspected either way"
    assert capture[0][3] is proven


def test_spoofed_syns_never_reach_the_firewall(monkeypatch):
    """The repro: five bare SYNs with a forged source got it blocked."""
    blocked = []
    monkeypatch.setattr(sniffer.config, "MODE", "block")
    monkeypatch.setattr(sniffer, "block_ip", lambda ip, **kw: blocked.append(ip))
    monkeypatch.setattr(sniffer.siem, "emit_detection", lambda **kw: None)
    monkeypatch.setattr(sniffer, "log_event", lambda *a, **kw: None)
    for _ in range(10):
        sniffer._process_packet(ATTACK.decode(), "192.0.2.53", 80, blockable=False)
    assert blocked == []
    for _ in range(10):
        sniffer._process_packet(ATTACK.decode(), "192.0.2.54", 80, blockable=True)
    assert set(blocked) == {"192.0.2.54"}


def test_an_address_inside_an_allowlisted_network_is_never_blocked(monkeypatch):
    import ipaddress
    blocked = []
    monkeypatch.setattr(sniffer.config, "MODE", "block")
    monkeypatch.setattr(sniffer.config, "ALLOWED_NETS",
                        [ipaddress.ip_network("192.0.2.0/24")])
    monkeypatch.setattr(sniffer, "block_ip", lambda ip, **kw: blocked.append(ip))
    monkeypatch.setattr(sniffer.siem, "emit_detection", lambda **kw: None)
    monkeypatch.setattr(sniffer, "log_event", lambda *a, **kw: None)
    for _ in range(10):
        sniffer._process_packet(ATTACK.decode(), "192.0.2.99", 80, blockable=True)
    assert blocked == []


def test_an_established_ipv6_source_is_blockable(capture):
    from scapy.all import IPv6
    sniffer.packet_callback(
        IPv6(src="2001:db8::53") / TCP(dport=80, flags="PA") / Raw(ATTACK))
    assert capture[0][1] == "2001:db8::53"
    assert capture[0][3] is True

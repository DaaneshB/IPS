"""Write demo/traffic.pcap, which `ipsd demo` plays into the live log.

    python -m tools.make_demo_pcap        (from IPS/, after rules.json changes)

One attack for every rule in rules.json and twice as many ordinary requests,
shuffled the same way each time, so the file only changes when the rules do.
Every address is from RFC 5737's documentation ranges. Most attacks come from
three sources, which labctl's traffic simulator also uses: that gives the
SIEM addresses that both sensors have seen.
"""
from __future__ import annotations

import json
import random
from pathlib import Path

IPS_ROOT = Path(__file__).resolve().parents[1]
RULES = IPS_ROOT / "Configurations" / "rules.json"
OUT = IPS_ROOT / "demo" / "traffic.pcap"

SERVER = "192.0.2.1"
ATTACKERS = ["203.0.113.7", "198.51.100.23", "192.0.2.99"]
BLOCKS = ["203.0.113", "198.51.100", "192.0.2"]
WEB_PORTS = (80, 8080, 443)
ORDINARY = [
    "GET /index.html HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
    "GET /api/v1/products?page=2 HTTP/1.1\r\nHost: shop.example.com\r\nAccept: application/json\r\n\r\n",
    "GET /static/logo.png HTTP/1.1\r\nHost: shop.example.com\r\n\r\n",
    "POST /api/v1/cart HTTP/1.1\r\nHost: shop.example.com\r\nContent-Type: application/json\r\n\r\n"
    '{"item": 42, "qty": 1}',
]


def requests() -> list[tuple[str, str, int]]:
    """(source address, payload, port) for every packet, in playing order."""
    rng = random.Random(11)

    def anyone() -> str:
        return f"{rng.choice(BLOCKS)}.{rng.randint(2, 254)}"

    out = []
    for rule in json.loads(RULES.read_text(encoding="utf-8")):
        port = rng.choice(rule["ports"])
        payload = (f"GET /search?q={rule['pattern']} HTTP/1.1\r\nHost: shop.example.com\r\n\r\n"
                   if port in WEB_PORTS else f"{rule['pattern']}\r\n")
        out.append((rng.choice(ATTACKERS) if rng.random() < 0.7 else anyone(), payload, port))
        out += [(anyone(), rng.choice(ORDINARY), 80) for _ in range(2)]
    rng.shuffle(out)
    return out


def main() -> None:
    from scapy.all import IP, TCP, Ether, Raw, wrpcap

    packets = []
    for i, (src, payload, port) in enumerate(requests()):
        p = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
             / IP(src=src, dst=SERVER) / TCP(sport=20000 + i, dport=port, flags="PA", seq=1, ack=1)
             / Raw(payload.encode()))
        p.time = 1798761600 + i
        packets.append(p)
    OUT.parent.mkdir(exist_ok=True)
    wrpcap(str(OUT), packets)
    print(f"wrote {OUT}: {len(packets)} packets")


if __name__ == "__main__":
    main()

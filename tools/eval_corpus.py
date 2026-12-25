"""Build the evaluation corpus: labelled items, written as deterministic pcaps.

Every corpus here is SYNTHETIC, and each one says how it was made in
`SOURCES`. None is real traffic. What the numbers measured on them mean, and
do not mean, is in docs/EVAL_BASELINE.md.

An *item* is one TCP connection carrying one payload: handshake, one or more
data segments, FIN. Items are told apart by (src_ip, src_port), so the scorer
can tie any event a sensor emits back to the item and its label without the
sensor knowing anything about the corpus. That is the whole interface:
pcap in, events out.

Inputs come from the SIEM repository this one is checked out in (rule
test vectors and the benign corpora) and from rules.json here. Their SHA-256s go
into the manifest, so a changed input is visible, and the pcaps are
byte-for-byte reproducible: fixed timestamps, fixed MACs, fixed sequence
numbers.

Addresses: RFC 5737 only. The access logs already use them; everything else
draws from the same three documentation blocks.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from itertools import pairwise
from pathlib import Path
from urllib.parse import unquote_plus

#: The "honeypot" every item connects to.
SERVER_IP = "192.0.2.1"
CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"
#: 2027-01-01T00:00:00Z. Any fixed value works; a fixed one is what matters.
BASE_TIME = 1798761600.0
FIRST_SRC_PORT = 10000

_DOC_BLOCKS = ("192.0.2", "198.51.100", "203.0.113")

#: How each corpus was made. Printed in the baseline doc next to its numbers.
SOURCES = {
    "attack-vectors": "The positive test vectors from the Sigma rules (socd/vectors.json), "
                      "sent verbatim as one TCP payload to a port their rule covers. "
                      "Synthetic; written by the rule author.",
    "evasion": "The HTTP attack vectors in five forms: plain, fully percent-encoded, "
               "upper-cased, double-encoded, and split across two TCP segments. Synthetic.",
    "rule-coverage": "Every rules.json pattern embedded in a request on each of its ports. "
                     "CIRCULAR: built from the rules, so it checks port scoping and wiring, "
                     "not detection quality.",
    "benign-regression": "samples/benign.log as HTTP requests. Synthetic; written alongside "
                         "the rules to pin fixed false positives, so a low rate is expected.",
    "benign-holdout": "samples/benign-holdout.log as HTTP requests. Synthetic; built from "
                      "real-world URL shapes, but by someone who has read the rules "
                      "(its generator says it is not a true holdout).",
    "benign-vectors": "The negative test vectors from the Sigma rules, sent verbatim to a port "
                      "their rule covers. Synthetic.",
    "benign-protocols": "BENIGN_PAYLOADS in tools/eval_corpus.py: HTTP, SSH, SMTP and FTP. "
                        "Synthetic; written by hand.",
}

ATTACK_CORPORA = ("attack-vectors", "evasion", "rule-coverage")
BENIGN_CORPORA = ("benign-regression", "benign-holdout", "benign-vectors", "benign-protocols")

#: Ordinary first messages: (port, payload).
BENIGN_PAYLOADS = [
    (80, "GET /index.html HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n"),
    (80, "GET /api/v1/products?page=2 HTTP/1.1\r\nHost: shop.example.com\r\n"
         "Accept: application/json\r\n\r\n"),
    (80, "POST /login HTTP/1.1\r\nHost: shop.example.com\r\n"
         "Content-Type: application/x-www-form-urlencoded\r\n\r\nuser=alice&pass=hunter2"),
    (22, "SSH-2.0-OpenSSH_9.6\r\n"),
    (25, "EHLO mail.example.com\r\n"),
    (21, "USER anonymous\r\n"),
    (80, "GET /static/logo.png HTTP/1.1\r\nHost: shop.example.com\r\n\r\n"),
    (80, "POST /api/v1/cart HTTP/1.1\r\nHost: shop.example.com\r\n"
         'Content-Type: application/json\r\n\r\n{"item": 42, "qty": 1}'),
]


@dataclass
class Item:
    corpus: str
    label: str                      # "attack" | "benign"
    payload: str
    dst_port: int
    src_ip: str = ""
    src_port: int = 0
    source_id: str = ""             # where it came from (vector id, log line number, rule)
    variant: str = "plain"
    #: Payload split points (character offsets); one segment when empty.
    splits: list[int] = field(default_factory=list)

    def key(self) -> str:
        return f"{self.src_ip}:{self.src_port}"


# --- Sources -----------------------------------------------------------------

_ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>\S+) (?P<target>\S+) (?P<proto>[^"]+)" '
    r'\d{3} \S+ "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"'
)


def http_request(method: str, target: str, proto: str = "HTTP/1.1",
                 referer: str = "-", user_agent: str = "") -> str:
    lines = [f"{method} {target} {proto}", "Host: example.com"]
    if referer and referer != "-":
        lines.append(f"Referer: {referer}")
    if user_agent:
        lines.append(f"User-Agent: {user_agent}")
    return "\r\n".join(lines) + "\r\n\r\n"


def items_from_access_log(lines: Iterable[str], corpus: str) -> list[Item]:
    """Combined-log-format lines -> benign HTTP requests on port 80."""
    out = []
    for n, line in enumerate(lines, 1):
        m = _ACCESS.match(line.rstrip("\r\n"))
        if not m:
            if line.strip():
                raise ValueError(f"{corpus}: line {n} is not combined log format: {line[:80]!r}")
            continue
        out.append(Item(
            corpus=corpus, label="benign", dst_port=80, src_ip=m["ip"],
            source_id=f"line {n}",
            payload=http_request(m["method"], m["target"], m["proto"], m["ref"], m["ua"]),
        ))
    return out


def vector_port(text: str, rule_ports: list[int] | None = None) -> int:
    """The service a rule test vector is written for.

    The owning rule's ports decide when they are known (rules.json carries
    the Sigma rule id since the per-rule action change): port 80 if the rule
    covers it, else the rule's first port. Otherwise, guess from the text.
    """
    if rule_ports:
        return 80 if 80 in rule_ports else sorted(rule_ports)[0]
    if text.startswith("SSH-"):
        return 22
    if text.startswith(("PORT ", "USER ", "PASS ")):
        return 21
    return 80


def items_from_vectors(vectors: list[dict], polarity: str, corpus: str, label: str,
                       ports_by_rule: dict[str, list[int]] | None = None) -> list[Item]:
    """Rule test vectors, verbatim. They are log-line shaped, not strict HTTP,
    and are kept that way so these numbers stay comparable with the SIEM's
    own rule tests, which match the same strings."""
    ports_by_rule = ports_by_rule or {}
    return [
        Item(corpus=corpus, label=label, payload=v["text"] + "\r\n\r\n",
             dst_port=vector_port(v["text"], ports_by_rule.get(v["id"].split(":")[0])),
             source_id=v["id"])
        for v in vectors if v["polarity"] == polarity
    ]


def items_from_rules(rules: list[dict]) -> list[Item]:
    out = []
    for rule in rules:
        for port in rule["ports"]:
            if port in (80, 443, 8080, 8443):
                payload = http_request("GET", f"/search?q={rule['pattern']}",
                                       user_agent="Mozilla/5.0")
            else:
                payload = f"{rule['pattern']}\r\n"
            out.append(Item(corpus="rule-coverage", label="attack", payload=payload,
                            dst_port=port, source_id=rule["name"]))
    return out


def items_from_protocols() -> list[Item]:
    return [Item(corpus="benign-protocols", label="benign", payload=payload, dst_port=port,
                 source_id=f"BENIGN_PAYLOADS[{i}]")
            for i, (port, payload) in enumerate(BENIGN_PAYLOADS)]


# --- Evasion variants --------------------------------------------------------

_UNRESERVED = re.compile(r"[A-Za-z0-9/?&=]")
_REQUEST = re.compile(r"^(?P<method>[A-Z]+) (?P<target>.+?) (?P<proto>HTTP/1\.[01])(?P<rest>.*)$", re.DOTALL)


def percent_encode(target: str) -> str:
    """Encode every character except letters, digits and / ? & =."""
    return "".join(c if _UNRESERVED.match(c) else "".join(f"%{b:02X}" for b in c.encode())
                   for c in target)


def _split_point(payload: str, patterns: list[str]) -> int:
    """Middle of the earliest rule keyword in the payload, else the middle of
    the payload: a split that a per-packet matcher cannot see across."""
    folded = payload.casefold()
    best: tuple[int, int] | None = None
    for p in patterns:
        if not p:
            continue
        at = folded.find(p)
        if at != -1 and (best is None or at < best[0]):
            best = (at, len(p))
    if best is None or best[1] < 2:
        return max(1, len(payload) // 2)
    return best[0] + best[1] // 2


def evasion_items(vectors: list[dict], patterns: list[str]) -> list[Item]:
    out = []
    for v in vectors:
        if v["polarity"] != "positive":
            continue
        m = _REQUEST.match(v["text"])
        if not m:
            continue  # not an HTTP request line (SSH banner, FTP PORT)
        method, target, proto, rest = m["method"], m["target"], m["proto"], m["rest"]
        # Some vectors are already percent-encoded; encoding those again
        # would make this variant a double encoding. Start from the decoded
        # form so "percent-encoded" means exactly one layer.
        pct = percent_encode(unquote_plus(target))
        forms = {
            "plain": target,
            "percent-encoded": pct,
            "upper-case": target.upper(),
            "double-encoded": pct.replace("%", "%25"),
        }
        for variant, t in forms.items():
            out.append(Item(corpus="evasion", label="attack", dst_port=80,
                            payload=f"{method} {t} {proto}{rest}\r\n\r\n",
                            source_id=v["id"], variant=variant))
        plain = f"{method} {target} {proto}{rest}\r\n\r\n"
        out.append(Item(corpus="evasion", label="attack", dst_port=80, payload=plain,
                        source_id=v["id"], variant="split-segments",
                        splits=[_split_point(plain, patterns)]))
    return out


# --- Addresses ---------------------------------------------------------------

def assign_addresses(items: list[Item]) -> None:
    """Give each item a unique (src_ip, src_port). Keeps an address the source
    already had (the access logs), draws the rest from RFC 5737 space."""
    for i, item in enumerate(items):
        if not item.src_ip:
            block = _DOC_BLOCKS[i % 3]
            item.src_ip = f"{block}.{10 + (i * 7) % 240}"
        if not any(item.src_ip.startswith(b + ".") for b in _DOC_BLOCKS):
            raise ValueError(f"{item.corpus} {item.source_id}: {item.src_ip} is not RFC 5737")
        item.src_port = FIRST_SRC_PORT + i
        if item.src_port > 65535:
            raise ValueError(f"{item.corpus}: too many items for one pcap")


# --- Pcap --------------------------------------------------------------------

def packets_for(item: Item, index: int, t0: float) -> list:
    """Handshake, data segment(s), FIN. Client -> server data carries ACK
    with SYN clear, which is what the sensor treats as a proven source."""
    from scapy.all import IP, TCP, Ether, Raw

    def frame(src, dst, smac, dmac, sport, dport, flags, seq, ack, data=b""):
        p = Ether(src=smac, dst=dmac) / IP(src=src, dst=dst, ttl=64, id=index & 0xFFFF) / \
            TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=64240)
        if data:
            p = p / Raw(load=data)
        return p

    c, s = item.src_ip, SERVER_IP
    cs, ss = item.src_port, item.dst_port
    cseq, sseq = 1000 + index, 50000 + index
    data = item.payload.encode("utf-8")
    cuts = [0] + [len(item.payload[:k].encode("utf-8")) for k in item.splits] + [len(data)]

    pkts = [
        frame(c, s, CLIENT_MAC, SERVER_MAC, cs, ss, "S", cseq, 0),
        frame(s, c, SERVER_MAC, CLIENT_MAC, ss, cs, "SA", sseq, cseq + 1),
        frame(c, s, CLIENT_MAC, SERVER_MAC, cs, ss, "A", cseq + 1, sseq + 1),
    ]
    seq = cseq + 1
    for a, b in pairwise(cuts):
        pkts.append(frame(c, s, CLIENT_MAC, SERVER_MAC, cs, ss, "PA", seq, sseq + 1, data[a:b]))
        seq += b - a
    pkts.append(frame(c, s, CLIENT_MAC, SERVER_MAC, cs, ss, "FA", seq, sseq + 1))
    for k, p in enumerate(pkts):
        p.time = t0 + k * 0.0001
    return pkts


def write_pcap(items: list[Item], path: Path) -> int:
    from scapy.all import wrpcap
    pkts = []
    for i, item in enumerate(items):
        pkts.extend(packets_for(item, i, BASE_TIME + i * 0.01))
    wrpcap(str(path), pkts)
    return len(pkts)


def write_items(items: list[Item], path: Path) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for item in items:
            row = asdict(item)
            row["key"] = item.key()
            f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")


def read_items(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def text_sha256(path: Path) -> str:
    """SHA-256 of a text input with CRLF folded to LF, so a Windows checkout
    (git may convert line endings) hashes the same as a Linux one."""
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


# --- Whole corpus ------------------------------------------------------------

def input_paths(siem_root: Path, ips_root: Path) -> dict[str, Path]:
    return {
        "socd/vectors.json": siem_root / "socd" / "vectors.json",
        "samples/benign.log": siem_root / "samples" / "benign.log",
        "samples/benign-holdout.log": siem_root / "samples" / "benign-holdout.log",
        "IPS/Configurations/rules.json": ips_root / "Configurations" / "rules.json",
    }


def build(siem_root: Path, ips_root: Path, out_dir: Path) -> dict:
    """Write every corpus's pcap and items file; return the manifest."""
    paths = input_paths(siem_root, ips_root)
    missing = [k for k, p in paths.items() if not p.exists()]
    if missing:
        raise FileNotFoundError(
            "corpus inputs not found (is the SIEM repository checked out at "
            f"{siem_root}?): {', '.join(missing)}")

    vectors = json.loads(paths["socd/vectors.json"].read_text(encoding="utf-8"))["vectors"]
    rules = json.loads(paths["IPS/Configurations/rules.json"].read_text(encoding="utf-8"))
    patterns = [r["pattern"].casefold() for r in rules]
    ports_by_rule: dict[str, list[int]] = {}
    for r in rules:
        if r.get("rule_id"):
            ports_by_rule.setdefault(r["rule_id"], sorted(set(r["ports"])))

    def log_lines(key):
        return paths[key].read_text(encoding="utf-8").splitlines()

    corpora = {
        "attack-vectors": items_from_vectors(vectors, "positive", "attack-vectors", "attack",
                                             ports_by_rule),
        "evasion": evasion_items(vectors, patterns),
        "rule-coverage": items_from_rules(rules),
        "benign-regression": items_from_access_log(log_lines("samples/benign.log"), "benign-regression"),
        "benign-holdout": items_from_access_log(log_lines("samples/benign-holdout.log"), "benign-holdout"),
        "benign-vectors": items_from_vectors(vectors, "negative", "benign-vectors", "benign",
                                             ports_by_rule),
        "benign-protocols": items_from_protocols(),
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "note": "Generated by `ips-eval baseline`. Pcaps are reproducible byte for byte; "
                "`ips-eval build --check` rebuilds and compares.",
        "inputs": {k: text_sha256(p) for k, p in paths.items()},
        "corpora": {},
    }
    for name, items in corpora.items():
        assign_addresses(items)
        pcap, jsonl = out_dir / f"{name}.pcap", out_dir / f"{name}.items.jsonl"
        n_packets = write_pcap(items, pcap)
        write_items(items, jsonl)
        manifest["corpora"][name] = {
            "label": items[0].label if items else None,
            "items": len(items),
            "packets": n_packets,
            "pcap_sha256": sha256(pcap),
            "items_sha256": sha256(jsonl),
            "source": SOURCES[name],
        }
    return manifest

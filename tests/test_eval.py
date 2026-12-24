"""The offline evaluator: corpus building, pcap replay, scoring, statistics."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote_plus

import pytest

from tools import eval_corpus as ec
from tools import ips_eval

IPS_ROOT = Path(__file__).resolve().parents[1]
SIEM_ROOT = IPS_ROOT.parent


# --- statistics ---------------------------------------------------------------

def test_wilson_zero_of_two_thousand_is_not_zero():
    lo, hi = ips_eval.wilson(0, 2000)
    assert lo == 0.0
    assert 0.0018 < hi < 0.0020          # ~0.19%: what "0 false positives" can still mean


def test_wilson_all_of_sixty_is_not_certain():
    lo, hi = ips_eval.wilson(60, 60)
    assert hi == pytest.approx(1.0) and 0.93 < lo < 0.95


def test_wilson_empty_sample_says_nothing():
    assert ips_eval.wilson(0, 0) == (0.0, 1.0)


# --- corpus building ----------------------------------------------------------

LOG = ('203.0.113.70 - - [17/Sep/2026:09:00:00 +0000] "GET /a?b=1 HTTP/1.1" 200 5 '
       '"https://example.com/" "curl/8.5.0"')


def test_access_log_line_becomes_an_http_request():
    [item] = ec.items_from_access_log([LOG], "benign-regression")
    assert item.src_ip == "203.0.113.70" and item.dst_port == 80
    assert item.payload.startswith("GET /a?b=1 HTTP/1.1\r\nHost: example.com\r\n")
    assert "Referer: https://example.com/\r\n" in item.payload
    assert item.payload.endswith("User-Agent: curl/8.5.0\r\n\r\n")


def test_unparseable_log_line_is_an_error_not_a_silent_skip():
    with pytest.raises(ValueError, match="line 1"):
        ec.items_from_access_log(["not a log line"], "benign-holdout")


@pytest.mark.parametrize("text,port", [
    ("SSH-2.0-libssh-0.9.6", 22), ("PORT 127,0,0,1,0,80", 21), ("GET / HTTP/1.1", 80)])
def test_vector_port(text, port):
    assert ec.vector_port(text) == port


def test_percent_encoding_is_exactly_one_layer():
    target = "/s?q=1' OR '1'='1 <script>"
    enc = ec.percent_encode(target)
    assert " " not in enc and "'" not in enc and "<" not in enc
    assert unquote_plus(enc) == target


VECTORS = [
    {"id": "v1", "polarity": "positive", "text": "GET /s?q=1 union select 1 HTTP/1.1"},
    {"id": "v2", "polarity": "positive", "text": "GET /s?q=1%20union%20select%201 HTTP/1.1"},
    {"id": "v3", "polarity": "positive", "text": "SSH-2.0-libssh-0.9.6"},
    {"id": "v4", "polarity": "negative", "text": "GET /index.html HTTP/1.1"},
]


def test_evasion_variants():
    items = ec.evasion_items(VECTORS, ["union select"])
    # Five forms for each HTTP positive; the SSH banner and the negative are skipped.
    assert len(items) == 10
    by = {(i.source_id, i.variant): i for i in items}
    for vid in ("v1", "v2"):
        pct = by[(vid, "percent-encoded")].payload.split(" ")[1]
        # An already-encoded vector is decoded first, so this stays one layer.
        assert unquote_plus(pct) == "/s?q=1 union select 1"
        assert "%25" in by[(vid, "double-encoded")].payload
    split = by[("v1", "split-segments")]
    [cut] = split.splits
    keyword_at = split.payload.find("union select")
    assert keyword_at < cut < keyword_at + len("union select")


def test_addresses_are_unique_and_documentation_space_only():
    items = [ec.Item(corpus="c", label="benign", payload="x", dst_port=80) for _ in range(5)]
    ec.assign_addresses(items)
    assert len({i.key() for i in items}) == 5
    assert all(i.src_ip.split(".")[0] in ("192", "198", "203") for i in items)

    bad = [ec.Item(corpus="c", label="benign", payload="x", dst_port=80, src_ip="10.0.0.1")]
    with pytest.raises(ValueError, match="RFC 5737"):
        ec.assign_addresses(bad)


# --- pcaps and replay -----------------------------------------------------------

def _small_corpus():
    items = [
        ec.Item(corpus="t", label="attack", dst_port=80, source_id="sqli",
                payload="GET /s?q=1 union select 1 HTTP/1.1\r\n\r\n"),
        ec.Item(corpus="t", label="benign", dst_port=80, source_id="ok",
                payload="GET /index.html HTTP/1.1\r\n\r\n"),
    ]
    split = "GET /s?q=1 union select 1 HTTP/1.1\r\n\r\n"
    items.append(ec.Item(corpus="t", label="attack", dst_port=80, source_id="split",
                         variant="split-segments", payload=split,
                         splits=[split.find("union select") + 6]))
    ec.assign_addresses(items)
    return items


def test_pcap_is_byte_for_byte_reproducible(tmp_path):
    items = _small_corpus()
    ec.write_pcap(items, tmp_path / "a.pcap")
    ec.write_pcap(items, tmp_path / "b.pcap")
    assert (tmp_path / "a.pcap").read_bytes() == (tmp_path / "b.pcap").read_bytes()


def test_replay_and_score_end_to_end(tmp_path):
    items = _small_corpus()
    ec.write_pcap(items, tmp_path / "t.pcap")
    ec.write_items(items, tmp_path / "t.items.jsonl")

    events, timing = ips_eval.run_python(ips_eval._read_packets(tmp_path / "t.pcap"))
    # 3 connections: one data segment, one data segment, two data segments.
    assert timing["payloads"] == 4
    assert all(e["blockable"] for e in events)          # PSH+ACK, handshake done

    result = ips_eval.score(ec.read_items(tmp_path / "t.items.jsonl"), events)
    assert result["flagged"] == 1
    assert not any(m.startswith("sqli ") for m in result["missed"])
    assert result["variants"]["plain"]["flagged"] == 1          # the attack, not the benign
    # KNOWN GAP, asserted so it cannot change unnoticed: a keyword split
    # across two TCP segments is not seen, because this sensor matches per
    # packet. `ipsd` follows connections and finds it (test_rust_parity.py).
    assert result["variants"]["split-segments"]["flagged"] == 0


def test_score_joins_on_source_address_and_port():
    items = [{"key": "192.0.2.10:10000", "label": "attack", "source_id": "a",
              "payload": "x", "variant": "plain"}]
    events = [{"src_ip": "192.0.2.10", "src_port": 10001, "dst_port": 80,
               "blockable": True, "rules": ["R"]},
              {"src_ip": "192.0.2.10", "src_port": 10000, "dst_port": 80,
               "blockable": False, "rules": ["R"]}]
    result = ips_eval.score(items, events)
    assert result["flagged"] == 1
    assert result["flagged_only_on_unblockable"] == 1


# --- packet extraction (shared with the live sensor) ----------------------------

def test_extract_packet_skips_what_the_sensor_skips():
    from scapy.all import IP, TCP, Raw

    from Handling import sniffer

    assert sniffer.extract_packet(IP(src="192.0.2.5") / TCP(dport=80, flags="S")) is None
    payload, src, port, blockable, sport = sniffer.extract_packet(
        IP(src="192.0.2.5") / TCP(sport=40000, dport=80, flags="PA")
        / Raw(load=b"GET / HTTP/1.1"))
    assert (payload, src, port, blockable, sport) == (
        "GET / HTTP/1.1", "192.0.2.5", 80, True, 40000)


# --- the committed manifest ---------------------------------------------------------

def test_baseline_inputs_have_not_changed_since_the_baseline_was_measured():
    """docs/EVAL_BASELINE.md was measured on specific inputs. If a rule, a test
    vector or a benign corpus changes, the baseline is stale: re-run
    `ips-eval baseline` and report the change against the old numbers."""
    paths = ec.input_paths(SIEM_ROOT, IPS_ROOT)
    if not all(p.exists() for p in paths.values()):
        pytest.skip("the SIEM repository is not checked out beside this one")
    committed = json.loads(ips_eval.MANIFEST.read_text(encoding="utf-8"))["inputs"]
    current = {k: ec.text_sha256(p) for k, p in paths.items()}
    changed = sorted(k for k in committed if committed[k] != current.get(k))
    assert not changed, (
        f"evaluation inputs changed since the baseline: {changed}. "
        "Run `ips-eval baseline` and compare against the old docs/EVAL_BASELINE.md.")

"""One packet, several matching rules: what gets logged, emitted and counted."""
from __future__ import annotations

import pytest

pytest.importorskip("scapy.all")

from Handling import sniffer  # noqa: E402
from Handling.matcher import PatternMatcher  # noqa: E402
from Handling.metrics import ThresholdTracker  # noqa: E402

RULES = [
    {"name": "Traversal", "pattern": "../", "ports": [80], "action": "block"},
    {"name": "Passwd", "pattern": "/etc/passwd", "ports": [80], "action": "block"},
    {"name": "Probe", "pattern": "probe-only", "ports": [80], "action": "alert"},
]
BOTH = "GET /../../etc/passwd HTTP/1.1"


@pytest.fixture
def sensor(monkeypatch):
    logged, emitted, blocked = [], [], []
    monkeypatch.setattr(sniffer, "pattern_matcher", PatternMatcher(RULES))
    monkeypatch.setattr(sniffer, "threshold_tracker", ThresholdTracker(count=3, window=60))
    monkeypatch.setattr(sniffer.config, "MODE", "block")
    monkeypatch.setattr(sniffer.config, "ALLOWED_NETS", [])
    monkeypatch.setattr(sniffer, "log_event", lambda msg, **kw: logged.append((msg, kw)))
    monkeypatch.setattr(sniffer.siem, "emit_detection", lambda **kw: emitted.append(kw))
    monkeypatch.setattr(sniffer, "block_ip", lambda ip, **kw: blocked.append(ip))
    return logged, emitted, blocked


def test_one_packet_with_two_rules_is_one_alert_naming_both(sensor):
    logged, emitted, _ = sensor
    sniffer._process_packet(BOTH, "192.0.2.70", 80)
    assert len(logged) == 1 and len(emitted) == 1
    msg, kw = logged[0]
    assert kw["attack_type"] == "Traversal"           # the primary, unchanged field
    assert "(also: Passwd)" in msg
    assert [r["name"] for r in emitted[0]["also"]] == ["Passwd"]


def test_a_packet_counts_once_toward_the_block_threshold(sensor):
    """Threshold 3. Two packets that each match two rules are two hits, not
    four -- otherwise a multi-rule payload blocks twice as fast."""
    _, _, blocked = sensor
    sniffer._process_packet(BOTH, "192.0.2.71", 80)
    sniffer._process_packet(BOTH, "192.0.2.71", 80)
    assert blocked == []
    sniffer._process_packet(BOTH, "192.0.2.71", 80)
    assert blocked == ["192.0.2.71"]


def test_an_alert_only_rule_never_blocks_or_counts(sensor):
    _, emitted, blocked = sensor
    for _ in range(10):
        sniffer._process_packet("GET /probe-only HTTP/1.1", "192.0.2.72", 80)
    assert blocked == []
    assert len(emitted) == 10 and not any(e["blocked"] for e in emitted)
    # It did not feed the threshold either: the next blockable packet is hit 1.
    sniffer._process_packet(BOTH, "192.0.2.72", 80)
    assert blocked == []


def test_a_rules_json_without_action_keeps_blocking():
    """A rules.json from before the field existed must behave as it did."""
    assert sniffer._may_block([{"name": "old", "pattern": "x", "ports": [80]}])
    assert not sniffer._may_block([{"name": "new", "pattern": "x", "ports": [80],
                                    "action": "alert"}])

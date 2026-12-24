"""The IPS matches the percent-decoded payload too, the way the SIEM does."""
import pytest

from Handling.matcher import PatternMatcher


# ---------------------------------------------------------------------------
# Percent-decoding (same rule as the SIEM evaluator and socd)
# ---------------------------------------------------------------------------

from Handling.matcher import normalize_payload  # noqa: E402

_DECODE_RULES = [
    {"name": "SQLi", "pattern": "union select", "ports": [80]},
    {"name": "XSS", "pattern": "<script", "ports": [80]},
    {"name": "Percent", "pattern": "%00", "ports": [80]},
]


@pytest.mark.parametrize("payload", [
    "GET /?q=1+union+select+1 HTTP/1.1",
    "GET /?q=1%20UNION%20SELECT%201 HTTP/1.1",
    "GET /?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1",
])
def test_encoded_payloads_are_caught(payload):
    matcher = PatternMatcher(_DECODE_RULES)
    assert matcher.find_matches(payload, 80)[0] is not None


def test_decoding_can_be_turned_off():
    matcher = PatternMatcher(_DECODE_RULES, decode=False)
    assert matcher.find_matches("GET /?q=1+union+select+1", 80)[0] is None


def test_decoding_happens_once_not_recursively():
    """%253C decodes to %3C, not to <. A second pass would inspect a string
    the client never sent."""
    assert "<" not in normalize_payload("GET /?q=%253Cscript")
    matcher = PatternMatcher(_DECODE_RULES)
    assert matcher.find_matches("GET /?q=%253Cscript", 80)[0] is None


def test_the_raw_form_is_kept():
    """A literal %00 is itself a signal; decoding must not erase it."""
    matcher = PatternMatcher(_DECODE_RULES)
    assert matcher.find_matches("GET /file.php%00.jpg", 80)[0]["name"] == "Percent"


def test_both_matchers_agree_on_decoded_input(monkeypatch):
    import Handling.matcher as matcher_module
    payloads = ["GET /?q=1+union+select+1", "GET /?q=%3Cscript%3E", "GET /plain"]
    fast = PatternMatcher(_DECODE_RULES)
    monkeypatch.setattr(matcher_module, "AHOCORASICK_AVAILABLE", False)
    slow = PatternMatcher(_DECODE_RULES)
    for p in payloads:
        a, b = fast.find_matches(p, 80)[0], slow.find_matches(p, 80)[0]
        assert (a or {}).get("name") == (b or {}).get("name"), p

"""Tests for the PatternMatcher detection engine.

These exercise whichever backend is installed (Aho-Corasick when available,
otherwise the naive fallback); both must satisfy the same contract.
"""
import pytest

import Configurations.config as config
from Handling.matcher import PatternMatcher

RULES = [
    {"name": "SQLi", "pattern": "UNION SELECT", "ports": [80, 443]},
    {"name": "XSS", "pattern": "<script>", "ports": [80]},
]


def test_match_returns_rule_and_time():
    m = PatternMatcher(RULES)
    rule, elapsed = m.find_matches("GET /?q=UNION SELECT 1", 80)
    assert rule["name"] == "SQLi"
    assert elapsed >= 0


def test_no_match_returns_none():
    m = PatternMatcher(RULES)
    rule, elapsed = m.find_matches("perfectly benign payload", 80)
    assert rule is None
    assert elapsed >= 0


def test_pattern_present_but_wrong_port_does_not_match():
    m = PatternMatcher(RULES)
    # <script> is only registered for port 80, not 22.
    rule, _ = m.find_matches("<script>alert(1)</script>", 22)
    assert rule is None


def test_pattern_matches_on_any_listed_port():
    m = PatternMatcher(RULES)
    rule, _ = m.find_matches("UNION SELECT password", 443)
    assert rule["name"] == "SQLi"


def test_matching_is_case_insensitive():
    m = PatternMatcher(RULES)
    for payload in ("union select 1", "UnIoN sElEcT 1", "UNION SELECT 1"):
        rule, _ = m.find_matches(payload, 80)
        assert rule is not None and rule["name"] == "SQLi"


def test_returns_earliest_ending_match_when_multiple_present():
    rules = [
        {"name": "late", "pattern": "second", "ports": [80]},
        {"name": "early", "pattern": "first", "ports": [80]},
    ]
    m = PatternMatcher(rules)
    rule, _ = m.find_matches("the first then the second", 80)
    assert rule["name"] == "early"


def test_empty_pattern_never_matches():
    rules = [{"name": "empty", "pattern": "", "ports": [80]}]
    m = PatternMatcher(rules)
    rule, _ = m.find_matches("any payload at all", 80)
    assert rule is None


def test_on_error_callback_invoked_and_swallowed():
    errors = []
    m = PatternMatcher(RULES, on_error=errors.append)
    # A non-string payload raises inside find_matches; it must not propagate.
    rule, elapsed = m.find_matches(12345, 80)
    assert rule is None
    assert elapsed >= 0
    assert len(errors) == 1
    assert "pattern matching" in errors[0].lower()


# ---------------------------------------------------------------------------
# The automaton is actually used
# ---------------------------------------------------------------------------

def test_the_automaton_is_used_when_the_dependency_is_installed():
    """The headline claim, asserted rather than advertised.

    `matcher.py` imported `pyahocorasick` -- the *distribution* name. The
    module it installs is `ahocorasick`, so the import always raised
    ImportError and the try/except silently selected the naive fallback. On
    every machine. For the whole life of the project.

    Nothing errored: `pip install pyahocorasick` succeeds, the dependency was
    present and importable, and the only symptom was a startup banner saying
    "Naive String Matching" next to a README promising O(n+z) Aho-Corasick.
    Had the import ever succeeded it would have crashed immediately --
    `__init__` called `pyahocorasick.Automaton()`, a name that was never
    bound. Two bugs, each perfectly concealed by the other and by the
    fallback.

    So: if the dependency is importable, the automaton must be in use. A
    silent downgrade is not an acceptable outcome for the one performance
    property this project is built on.
    """
    import importlib.util

    if importlib.util.find_spec("ahocorasick") is None:
        pytest.skip("pyahocorasick is not installed in this environment")

    from Handling.matcher import AHOCORASICK_AVAILABLE, PatternMatcher

    assert AHOCORASICK_AVAILABLE is True, (
        "the dependency imports but the matcher does not think so -- "
        "check the import name, not the distribution name")
    matcher = PatternMatcher(config.RULES)
    assert matcher.use_ahocorasick is True


def test_the_automaton_and_the_fallback_agree():
    """Parity across the rule set's own patterns.

    The automaton branch had never executed, so nothing had ever checked it
    produced the same verdicts as the naive scan. Comparing them on every
    pattern in the live rule set is the cheapest way to keep it honest.
    """
    import importlib.util

    if importlib.util.find_spec("ahocorasick") is None:
        pytest.skip("pyahocorasick is not installed in this environment")

    from Handling.matcher import PatternMatcher

    automaton = PatternMatcher(config.RULES)
    naive = PatternMatcher(config.RULES)
    naive.use_ahocorasick = False
    assert automaton.use_ahocorasick and not naive.use_ahocorasick

    cases = []
    for rule in config.RULES:
        pattern = rule["pattern"]
        port = rule["ports"][0] if rule["ports"] else 80
        cases.append((f"GET /?x={pattern} HTTP/1.1", port))
        cases.append((f"GET /?x={pattern.upper()} HTTP/1.1", port))
        # And on a port the rule does not cover, so port scoping is compared
        # too rather than only the pattern search.
        cases.append((f"GET /?x={pattern} HTTP/1.1", 9999))
    cases += [("GET /healthz HTTP/1.1", 80),
              ("POST /api/v1/login HTTP/1.1", 80),
              ("GET /static/app.css HTTP/1.1", 80)]

    disagreements = []
    for payload, port in cases:
        a, _ = automaton.find_matches(payload, port)
        n, _ = naive.find_matches(payload, port)
        if (a or {}).get("name") != (n or {}).get("name"):
            disagreements.append((payload, (a or {}).get("name"),
                                  (n or {}).get("name")))
    assert not disagreements, f"{len(disagreements)} disagreement(s): {disagreements[:5]}"


# --- all matches per packet ----------------------------------------------------

def _rules_for_all_matches():
    return [
        {"name": "Traversal", "pattern": "../", "ports": [80], "action": "block"},
        {"name": "Passwd", "pattern": "/etc/passwd", "ports": [80], "action": "alert"},
        {"name": "Elsewhere", "pattern": "etc", "ports": [21]},
    ]


@pytest.mark.parametrize("use_ac", [True, False])
def test_every_matching_rule_is_reported_once_in_payload_order(use_ac):
    from Handling.matcher import AHOCORASICK_AVAILABLE, PatternMatcher
    if use_ac and not AHOCORASICK_AVAILABLE:
        pytest.skip("pyahocorasick not installed")
    m = PatternMatcher(_rules_for_all_matches())
    m.use_ahocorasick = use_ac and m.use_ahocorasick
    rules, _ = m.find_all_matches("GET /../../etc/passwd/../ HTTP/1.1", 80)
    # "../" ends first; each rule once even though "../" occurs three times;
    # the port-21 rule is out of scope.
    assert [r["name"] for r in rules] == ["Traversal", "Passwd"]
    first, _ = m.find_matches("GET /../../etc/passwd/../ HTTP/1.1", 80)
    assert first["name"] == "Traversal"

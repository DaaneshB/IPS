"""Tests for the configuration and rule loader."""
import json
import sys
import types

import pytest

import Configurations.config as config


def test_default_rules_load_and_are_nonempty():
    rules = config.load_rules()
    assert isinstance(rules, list)
    assert len(rules) > 0


def test_every_rule_has_required_shape():
    for rule in config.load_rules():
        assert set(rule) >= {"name", "pattern", "ports"}
        assert rule["name"]
        assert rule["pattern"]
        assert isinstance(rule["ports"], list) and rule["ports"]


def test_rules_constant_matches_loader():
    assert config.RULES == config.load_rules()


def test_missing_file_raises(tmp_path):
    with pytest.raises(RuntimeError, match="not found"):
        config.load_rules(str(tmp_path / "nope.json"))


def test_invalid_json_raises(tmp_path):
    bad = tmp_path / "rules.json"
    bad.write_text("{not valid json")
    with pytest.raises(RuntimeError, match="invalid JSON"):
        config.load_rules(str(bad))


def test_empty_rules_raises(tmp_path):
    empty = tmp_path / "rules.json"
    empty.write_text("[]")
    with pytest.raises(RuntimeError, match="no signatures"):
        config.load_rules(str(empty))


def test_rule_missing_keys_raises(tmp_path):
    f = tmp_path / "rules.json"
    f.write_text(json.dumps([{"name": "x", "pattern": "y"}]))
    with pytest.raises(RuntimeError, match="missing keys"):
        config.load_rules(str(f))


def test_rule_empty_pattern_raises(tmp_path):
    f = tmp_path / "rules.json"
    f.write_text(json.dumps([{"name": "x", "pattern": "", "ports": [80]}]))
    with pytest.raises(RuntimeError, match="empty pattern"):
        config.load_rules(str(f))


def test_monitored_ports_cover_every_rule_port():
    ports_in_rules = {p for rule in config.RULES for p in rule["ports"]}
    assert set(config.MONITORED_PORTS) == ports_in_rules
    assert config.MONITORED_PORTS == sorted(config.MONITORED_PORTS)


def test_build_bpf_filter_lists_each_port():
    expr = config.build_bpf_filter([80, 443])
    assert expr == "(tcp or udp) and (port 80 or port 443)"


def test_build_bpf_filter_empty_ports_returns_empty_string():
    assert config.build_bpf_filter([]) == ""


# ---------------------------------------------------------------------------
# Interface discovery and the block-mode guard
# ---------------------------------------------------------------------------

_CONFIG_ENV = ("IPS_INTERFACE", "IPS_MODE", "IPS_ALLOWED_IPS",
               "IPS_CONFIRM_BLOCK")


@pytest.fixture
def reload_config(monkeypatch):
    """Re-import config under a given environment, then restore it.

    The knobs are read at import time, so a test that only sets os.environ
    changes nothing -- but `importlib.reload` mutates the existing module
    object in place, which means the last reload's values stay visible to
    every later test. That is not hypothetical: without the teardown below,
    leaving MODE as "alert" broke an injector test in another file, and only
    when the files ran in that order.

    Module-level configuration read at import is convenient and makes tests
    order-dependent. The fixture is the price of that choice.
    """
    import importlib

    import Configurations.config as config

    def load(**env):
        for key in _CONFIG_ENV:
            monkeypatch.delenv(key, raising=False)
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        return importlib.reload(config)

    yield load

    for key in _CONFIG_ENV:
        monkeypatch.delenv(key, raising=False)
    importlib.reload(config)


def test_loopback_is_always_allowlisted(reload_config):
    """Blocking 127.0.0.1 is the IPS firewalling the machine away from
    itself, and on a loopback capture it is the likeliest source address to
    trip a rule."""
    config = reload_config()
    assert "127.0.0.1" in config.ALLOWED_IPS
    assert "::1" in config.ALLOWED_IPS

    config = reload_config(IPS_ALLOWED_IPS="192.0.2.1")
    assert {"127.0.0.1", "::1", "192.0.2.1"} <= config.ALLOWED_IPS, (
        "an explicit allowlist must add to the built-in one, not replace it")


def test_block_on_a_live_adapter_needs_confirmation(reload_config):
    """The one combination that can take the machine off the network must not
    be reachable by running the module with no arguments."""
    config = reload_config(IPS_INTERFACE="Ethernet",
                            IPS_MODE="block")
    assert config.REQUIRE_BLOCK_CONFIRMATION is True

    config = reload_config(IPS_INTERFACE="Ethernet",
                            IPS_MODE="block", IPS_CONFIRM_BLOCK="1")
    assert config.REQUIRE_BLOCK_CONFIRMATION is False


def test_block_on_loopback_needs_no_confirmation(reload_config):
    """Nothing on loopback belongs to anyone else, so blocking there is free.
    The guard must not become friction in the safe case -- that is how
    people set the confirmation variable permanently and forget it."""
    config = reload_config(IPS_INTERFACE="lo", IPS_MODE="block")
    assert config.REQUIRE_BLOCK_CONFIRMATION is False


def test_alert_mode_never_needs_confirmation(reload_config):
    config = reload_config(IPS_INTERFACE="Ethernet",
                            IPS_MODE="alert")
    assert config.REQUIRE_BLOCK_CONFIRMATION is False


@pytest.mark.parametrize("name,expected", [
    ("lo", True),
    ("Npcap Loopback Adapter", True),
    ("Adapter for loopback traffic capture", True),
    ("LOOPBACK", True),
    ("Ethernet", False),
    ("Wi-Fi", False),
    ("", False),
    (None, False),
])
def test_loopback_detection(name, expected):
    import Configurations.config as config
    assert config.is_loopback_interface(name) is expected


def test_the_default_interface_is_not_a_linux_name_on_windows(monkeypatch):
    """The default was the literal "lo", which does not exist on Windows --
    so the out-of-the-box run died inside scapy, and fixing it required
    knowing to call get_windows_if_list() first.

    Windows is simulated here because this cannot be reached on Linux, and
    it is the platform where the old default was wrong.
    """
    import Configurations.config as config

    monkeypatch.delenv("IPS_INTERFACE", raising=False)
    monkeypatch.setattr(config.os, "name", "nt")

    fake = types.ModuleType("scapy.arch.windows")
    fake.get_windows_if_list = lambda: [
        {"name": "Ethernet", "ips": ["192.0.2.10"]},
        {"name": "Npcap Loopback Adapter", "ips": ["127.0.0.1"]},
    ]
    monkeypatch.setitem(sys.modules, "scapy.arch.windows", fake)

    assert config._default_interface() == "Npcap Loopback Adapter"


def test_windows_without_a_loopback_adapter_falls_back_to_a_real_one(monkeypatch):
    """The Npcap loopback adapter is an install-time option, so its absence
    is normal rather than an error."""
    import Configurations.config as config

    monkeypatch.delenv("IPS_INTERFACE", raising=False)
    monkeypatch.setattr(config.os, "name", "nt")

    fake = types.ModuleType("scapy.arch.windows")
    fake.get_windows_if_list = lambda: [
        {"name": "Disconnected", "ips": []},
        {"name": "Wi-Fi", "ips": ["192.0.2.22"]},
    ]
    monkeypatch.setitem(sys.modules, "scapy.arch.windows", fake)

    assert config._default_interface() == "Wi-Fi"


def test_an_explicit_interface_always_wins(monkeypatch):
    import Configurations.config as config

    monkeypatch.setenv("IPS_INTERFACE", "Ethernet 2")
    assert config._default_interface() == "Ethernet 2"

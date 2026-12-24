"""Tests for the configuration and rule loader."""
import json
import sys
import types

import pytest

import Configurations.config as config
from tests.pcap import compile_filter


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


@pytest.mark.parametrize("action", ["Block", "drop", "", 1])
def test_rule_with_unknown_action_raises(tmp_path, action):
    """It used to mean alert: a typo in one word switched blocking off."""
    f = tmp_path / "rules.json"
    f.write_text(json.dumps([{"name": "x", "pattern": "y", "ports": [80], "action": action}]))
    with pytest.raises(RuntimeError, match="action"):
        config.load_rules(str(f))


def test_monitored_ports_cover_every_rule_port():
    ports_in_rules = {p for rule in config.RULES for p in rule["ports"]}
    assert set(config.MONITORED_PORTS) == ports_in_rules
    assert config.MONITORED_PORTS == sorted(config.MONITORED_PORTS)


def test_build_bpf_filter_lists_each_port():
    expr = config.build_bpf_filter([80, 443])
    assert expr == "(tcp or udp) and (dst port 80 or dst port 443)"


def test_build_bpf_filter_empty_ports_returns_empty_string():
    assert config.build_bpf_filter([]) == ""


# ---------------------------------------------------------------------------
# Interface discovery and the block-mode guard
# ---------------------------------------------------------------------------

_CONFIG_ENV = ("IPS_INTERFACE", "IPS_MODE", "IPS_ALLOWED_IPS",
               "IPS_CONFIRM_BLOCK", "IPS_NUM_WORKERS", "IPS_QUEUE_MAXSIZE",
               "IPS_HEARTBEAT_SECONDS", "IPS_FIREWALL", "SSH_CLIENT")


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

    NOTE: `scapy.all` is faked as well, and that is not incidental.
    Patching `os.name` patches the real module, and importing scapy then
    dies with `ModuleNotFoundError: No module named 'nt'` -- scapy imports a
    module named by `os.name`. The blanket `except Exception` in the
    resolver swallowed it, so this test silently exercised the *enumeration
    fallback* while its name claimed to cover the primary branch. Faking
    `scapy.all` without a `loopback_name` keeps that fall-through
    deliberate and visible rather than accidental.
    """
    import Configurations.config as config

    monkeypatch.delenv("IPS_INTERFACE", raising=False)
    monkeypatch.setattr(config, "_PLATFORM", "nt")

    no_loopback = types.ModuleType("scapy.all")
    no_loopback.conf = types.SimpleNamespace()      # no loopback_name attribute
    monkeypatch.setitem(sys.modules, "scapy.all", no_loopback)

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
    monkeypatch.setattr(config, "_PLATFORM", "nt")

    # No `loopback_name`, so the resolver must fall through to enumeration.
    # Faked explicitly: with the platform seam in place the real scapy now
    # imports fine on Linux and would hand back "lo", quietly testing
    # nothing. Previously this fell through only because patching os.name
    # broke the import by accident.
    no_loopback = types.ModuleType("scapy.all")
    no_loopback.conf = types.SimpleNamespace()
    monkeypatch.setitem(sys.modules, "scapy.all", no_loopback)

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


def test_capture_timeout_is_none_not_zero():
    """`timeout: 0` is not "no timeout" -- it is "stop immediately".

    scapy computes `stoptime = now + timeout` whenever timeout is not None,
    so 0 ends the capture on the first loop iteration. The value shipped as
    0 with the comment "Continuous monitoring", which meant live capture
    exited after roughly ten milliseconds having processed nothing, on every
    platform and every interface, while printing a normal-looking shutdown
    summary.

    Asserted as an identity check rather than falsiness: `0 == False` and
    both are falsy, so `assert not timeout` would pass on the broken value.
    """
    timeout = config.PACKET_PROCESSING_CONFIG["timeout"]
    assert timeout is None, (
        f"timeout is {timeout!r}; only None means run until stopped")


def test_the_windows_pseudo_loopback_is_never_chosen(monkeypatch):
    """"Loopback Pseudo-Interface 1" contains "loopback" and cannot capture.

    The old resolver fell back to a substring match on "loopback", which
    picked the Windows pseudo-adapter on a machine with no separate Npcap
    loopback adapter. The sniffer bound to it, saw zero packets, and
    reported a clean shutdown -- the failure mode this project keeps
    producing: a plausible fallback hiding a dead primary path.
    """
    import sys as _sys
    import types

    monkeypatch.setattr(config, "_PLATFORM", "nt")
    monkeypatch.delenv("IPS_INTERFACE", raising=False)

    fake_all = types.ModuleType("scapy.all")
    fake_all.conf = types.SimpleNamespace(loopback_name=r"\Device\NPF_Loopback")
    fake_win = types.ModuleType("scapy.arch.windows")
    fake_win.get_windows_if_list = lambda: [
        {"name": "Loopback Pseudo-Interface 1", "ips": ["127.0.0.1"]},
        {"name": "Wi-Fi", "ips": ["192.168.0.10"]},
    ]
    monkeypatch.setitem(_sys.modules, "scapy.all", fake_all)
    monkeypatch.setitem(_sys.modules, "scapy.arch.windows", fake_win)

    chosen = config._default_interface()
    assert chosen == r"\Device\NPF_Loopback"
    assert "Pseudo-Interface" not in chosen


def test_available_interfaces_includes_the_loopback_device(monkeypatch):
    """The preflight check refuses to start on an interface it cannot find.

    get_windows_if_list() lists adapters and the loopback device is not one,
    so building the list from it alone omits exactly the name the default
    resolves to -- turning a correct default into "that interface does not
    exist".
    """
    import sys as _sys
    import types

    monkeypatch.setattr(config, "_PLATFORM", "nt")
    fake_all = types.ModuleType("scapy.all")
    fake_all.conf = types.SimpleNamespace(loopback_name=r"\Device\NPF_Loopback")
    fake_win = types.ModuleType("scapy.arch.windows")
    fake_win.get_windows_if_list = lambda: [{"name": "Wi-Fi", "ips": ["192.168.0.10"]}]
    monkeypatch.setitem(_sys.modules, "scapy.all", fake_all)
    monkeypatch.setitem(_sys.modules, "scapy.arch.windows", fake_win)

    names = config.available_interfaces()
    assert r"\Device\NPF_Loopback" in names
    assert "Wi-Fi" in names


def test_the_loopback_device_counts_as_loopback():
    """Loopback is always allowlisted, so the device name must be recognised
    as loopback or a live run would be free to block 127.0.0.1."""
    assert config.is_loopback_interface(r"\Device\NPF_Loopback")


# --- IPS_EXTRA_PORTS -------------------------------------------------------
#
# The lab targets listen on 3000 (Juice Shop) and 8080 (DVWA). No signature
# covers either, so before this existed the IPS captured nothing from them
# and reported a clean run -- the SIEM filled up anyway via labctl reading
# the access log, which is what kept it looking healthy.

def test_a_bare_port_is_treated_as_http():
    assert config.parse_extra_ports("3000") == [(3000, 80)]


def test_an_explicit_alias_is_honoured():
    assert config.parse_extra_ports("5433:5432") == [(5433, 5432)]


def test_several_entries_and_whitespace():
    assert config.parse_extra_ports(" 3000 , 8080:80 ") == [(3000, 80), (8080, 80)]


def test_empty_and_unset_are_no_ops():
    assert config.parse_extra_ports("") == []
    assert config.parse_extra_ports(None) == []


@pytest.mark.parametrize("spec", ["http", "3000:web", "abc:80"])
def test_a_non_numeric_entry_refuses_to_start(spec):
    with pytest.raises(RuntimeError, match="not a port"):
        config.parse_extra_ports(spec)


@pytest.mark.parametrize("spec", ["0", "65536", "70000:80", "80:0"])
def test_an_out_of_range_port_refuses_to_start(spec):
    with pytest.raises(RuntimeError, match="outside 1-65535"):
        config.parse_extra_ports(spec)


def test_an_aliased_port_inherits_the_model_ports_rules():
    rules = [
        {"name": "sqli", "pattern": "' or 1=1", "ports": [80, 443]},
        {"name": "ssh-brute", "pattern": "root", "ports": [22]},
    ]
    added = config.apply_extra_ports(rules, [(3000, 80)])

    assert rules[0]["ports"] == [80, 443, 3000]
    assert rules[1]["ports"] == [22], "a non-HTTP rule must not inherit an HTTP alias"
    assert added == [(3000, 80, 1)]


def test_aliasing_a_port_no_signature_covers_refuses_to_start():
    """Silently accepting this is the exact bug the feature works around:
    capture would widen, nothing would ever match, and the run would look
    healthy."""
    rules = [{"name": "sqli", "pattern": "' or 1=1", "ports": [80]}]
    with pytest.raises(RuntimeError, match="no signature covers port 9999"):
        config.apply_extra_ports(rules, [(3000, 9999)])


def test_aliasing_is_idempotent():
    rules = [{"name": "sqli", "pattern": "x", "ports": [80]}]
    config.apply_extra_ports(rules, [(3000, 80)])
    config.apply_extra_ports(rules, [(3000, 80)])
    assert rules[0]["ports"].count(3000) == 1


def test_the_capture_filter_covers_every_aliased_port():
    """The filter and the matcher must agree. A port in the rules but not in
    the BPF expression is never captured; a port in the filter but not in the
    rules is captured and discarded."""
    rules = [{"name": "sqli", "pattern": "x", "ports": [80]}]
    config.apply_extra_ports(rules, [(3000, 80)])
    ports = sorted({p for rule in rules for p in rule["ports"]})
    bpf = config.build_bpf_filter(ports)
    assert "port 3000" in bpf
    assert "port 80" in bpf


# --- interfaces that say loopback but cannot capture ----------------------

@pytest.mark.parametrize("name", [
    "Loopback Pseudo-Interface 1",
    "loopback pseudo-interface 2",
    "Microsoft KM-TEST Loopback Adapter",
])
def test_uncapturable_loopback_names_are_rejected(name):
    """Both carry the word "loopback" and neither delivers 127.0.0.1 traffic.

    `Loopback Pseudo-Interface 1` is Windows' own pseudo-adapter -- Npcap
    delivers loopback via \\Device\\NPF_Loopback instead. The KM-TEST
    adapter is a virtual NIC scapy names when Npcap is absent. Binding to
    either captures nothing while looking entirely correct, which is the
    failure mode this whole area keeps producing.
    """
    assert config.is_capturable_loopback(name) is False


@pytest.mark.parametrize("name", ["lo", r"\Device\NPF_Loopback"])
def test_real_loopback_names_are_accepted(name):
    assert config.is_capturable_loopback(name) is True


def test_uncapturable_names_are_still_safe_for_block_mode():
    """The two questions are deliberately separate.

    "Can packets be captured here" and "could a firewall rule here cut the
    machine off the network" have different answers for the pseudo-adapter:
    no and no. Conflating them into one predicate would give a wrong answer
    to one of the two whichever way it went.
    """
    assert config.is_loopback_interface("Loopback Pseudo-Interface 1") is True
    assert config.is_capturable_loopback("Loopback Pseudo-Interface 1") is False


def test_the_default_prefers_scapys_loopback_name_over_enumeration(monkeypatch):
    """Asserts the branch that actually runs on the user's machine.

    The two older Windows tests could not reach it: patching `os.name`
    breaks `import scapy.all`, so they fell through to enumeration. This one
    fakes `scapy.all` properly and fails loudly if enumeration is consulted
    at all.
    """
    import Configurations.config as config

    monkeypatch.delenv("IPS_INTERFACE", raising=False)
    monkeypatch.setattr(config, "_PLATFORM", "nt")

    fake_all = types.ModuleType("scapy.all")
    fake_all.conf = types.SimpleNamespace(loopback_name=r"\Device\NPF_Loopback")
    monkeypatch.setitem(sys.modules, "scapy.all", fake_all)

    def _must_not_be_called():
        raise AssertionError("enumeration was consulted despite loopback_name")

    fake_win = types.ModuleType("scapy.arch.windows")
    fake_win.get_windows_if_list = _must_not_be_called
    monkeypatch.setitem(sys.modules, "scapy.arch.windows", fake_win)

    assert config._default_interface() == r"\Device\NPF_Loopback"


# --- the filter must compile, not merely stringify ------------------------

@pytest.mark.parametrize("linktype", [1, 12, 113])  # EN10MB, RAW, LINUX_SLL
def test_the_capture_filter_compiles(linktype):
    """`build_bpf_filter` was only ever asserted against by string equality.

    A filter libpcap rejects would have passed every existing test, and the
    rejection happens inside the capture thread where nothing reads it --
    so it surfaced as zero packets and no error.
    """
    compile_filter(config.BPF_FILTER, linktype=linktype)


def test_a_filter_with_extra_ports_still_compiles(monkeypatch):
    rules = [{"name": "x", "pattern": "y", "ports": [80]}]
    config.apply_extra_ports(rules, config.parse_extra_ports("3000,8080"))
    ports = sorted({p for r in rules for p in r["ports"]})
    compile_filter(config.build_bpf_filter(ports), linktype=1)


def test_the_compile_check_actually_detects_a_bad_filter():
    """A validation test that cannot fail is worse than none -- it reports
    coverage it does not have. This proves the harness detects rejection."""
    compile_filter("tcp")  # skips without libpcap, outside the block below
    with pytest.raises(Exception, match="notanumber|unknown port"):
        compile_filter("port notanumber")


def test_a_cidr_allowlist_entry_covers_its_network(reload_config):
    """It was an exact string match, so a network entry protected nothing."""
    config = reload_config(IPS_ALLOWED_IPS="198.51.100.0/24, 192.0.2.7")
    assert config.is_allowed("198.51.100.200")
    assert config.is_allowed("192.0.2.7")
    assert not config.is_allowed("192.0.2.8")
    assert not config.is_allowed("203.0.113.1")
    assert config.is_allowed("127.0.0.5"), "all of loopback, not one address"
    assert config.is_allowed("::1")


def test_a_malformed_allowlist_entry_refuses_to_start(reload_config):
    with pytest.raises(ValueError, match="IPS_ALLOWED_IPS"):
        reload_config(IPS_ALLOWED_IPS="198.51.100.0/24,gateway")


@pytest.mark.parametrize("env", [
    {"IPS_NUM_WORKERS": "0"},
    {"IPS_QUEUE_MAXSIZE": "0"},
    {"IPS_HEARTBEAT_SECONDS": "-1"},
    {"IPS_HEARTBEAT_SECONDS": "nan"},
    {"IPS_NUM_WORKERS": "two"},
])
def test_settings_that_would_silently_disable_detection_are_refused(reload_config, env):
    """0 workers inspected nothing; a 0 maxsize made the queue unbounded."""
    with pytest.raises(ValueError):
        reload_config(**env)


def test_default_mode_is_alert(reload_config):
    """The documented default. It was `block`."""
    assert reload_config().MODE == "alert"


def test_ipset_is_the_default_backend(reload_config):
    assert reload_config().FIREWALL_BACKEND == "ipset"


def test_live_block_mode_needs_an_operator_allowlist(reload_config):
    config = reload_config(IPS_INTERFACE="eth0", IPS_MODE="block")
    assert config.BLOCK_WITHOUT_ALLOWLIST is True
    config = reload_config(IPS_INTERFACE="eth0", IPS_MODE="block",
                           IPS_ALLOWED_IPS="198.51.100.7")
    assert config.BLOCK_WITHOUT_ALLOWLIST is False
    assert reload_config(IPS_INTERFACE="lo", IPS_MODE="block").BLOCK_WITHOUT_ALLOWLIST is False


def test_the_ssh_peer_is_always_allowlisted(reload_config):
    config = reload_config(SSH_CLIENT="198.51.100.9 51234 2222")
    assert config.is_allowed("198.51.100.9")
    assert reload_config(SSH_CLIENT="garbage").SSH_PEER_IPS == set()


def test_iptables_block_mode_on_a_live_interface_is_uncapped(reload_config):
    config = reload_config(IPS_INTERFACE="eth0", IPS_MODE="block", IPS_FIREWALL="iptables")
    assert config.UNCAPPED_LIVE_BLOCKING is (config._PLATFORM != "nt")
    config = reload_config(IPS_INTERFACE="eth0", IPS_MODE="block", IPS_FIREWALL="ipset")
    assert config.UNCAPPED_LIVE_BLOCKING is False
    assert config.IPSD_ONLY_FIREWALL is False


def test_an_ipv4_address_written_as_ipv6_is_allowlisted_as_ipv4(reload_config):
    config = reload_config(IPS_ALLOWED_IPS="::ffff:192.0.2.9,::ffff:198.51.100.0/120")
    assert config.is_allowed("192.0.2.9") and config.is_allowed("198.51.100.7")
    assert not config.is_allowed("192.0.2.10")


def test_nftables_is_accepted_but_only_ipsd_blocks_with_it(reload_config):
    config = reload_config(IPS_INTERFACE="lo", IPS_MODE="block", IPS_FIREWALL="nftables")
    assert config.IPSD_ONLY_FIREWALL is (config._PLATFORM != "nt")
    assert reload_config(IPS_MODE="alert", IPS_FIREWALL="nftables").IPSD_ONLY_FIREWALL is False

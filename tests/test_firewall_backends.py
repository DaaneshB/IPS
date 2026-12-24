"""IPv6 blocking, the ipset backend, and conntrack confirmation."""
from __future__ import annotations

import subprocess

import pytest

import Handling.post_detection as pd


class R:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


@pytest.fixture(autouse=True)
def _posix(monkeypatch, tmp_path):
    monkeypatch.setattr(pd, "_IS_WINDOWS", False)
    monkeypatch.setattr(pd, "LOG_FILE", str(tmp_path / "e.log"))
    monkeypatch.setattr(pd._config, "FIREWALL_BACKEND", "iptables")
    monkeypatch.setattr(pd._config, "CONNTRACK_CHECK", "off")
    monkeypatch.setattr(pd, "_ipset_ready", set())
    monkeypatch.setattr(pd, "_conntrack_warned", False)
    yield
    pd.BLOCKED_IPS.clear()
    pd._blocked_until.clear()


# -- IPv6 -------------------------------------------------------------------

def test_ipv6_uses_ip6tables_and_ipv4_iptables():
    assert pd._block_command("2001:db8::7")[0] == "ip6tables"
    assert pd._unblock_command("2001:db8::7")[0] == "ip6tables"
    assert pd._check_command("2001:db8::7")[:2] == ["ip6tables", "-C"]
    assert pd._block_command("198.51.100.4")[0] == "iptables"


def test_listing_reads_both_tables_and_tolerates_a_missing_ip6tables():
    v4 = '-A INPUT -s 198.51.100.4/32 -m comment --comment "IPS Block" -j DROP\n'
    v6 = '-A INPUT -s 2001:db8::7/128 -m comment --comment "IPS Block" -j DROP\n'
    seen = []

    def runner(cmd, timeout=10):
        if cmd[0] == "ipset":
            return R(1, stderr="The set with the given name does not exist")
        seen.append(cmd[0])
        return R(0, v4) if cmd[0] == "iptables" else R(0, v6)

    assert pd.list_blocked(runner=runner) == ["198.51.100.4/32", "2001:db8::7/128"]
    assert seen == ["iptables", "ip6tables"]

    def no_v6(cmd, timeout=10):
        if cmd[0] == "ip6tables":
            raise FileNotFoundError("ip6tables")
        return R(0, v4)

    assert pd.list_blocked(runner=no_v6) == ["198.51.100.4/32"]


# -- ipset ------------------------------------------------------------------

def test_ipset_backend_commands(monkeypatch):
    monkeypatch.setattr(pd._config, "FIREWALL_BACKEND", "ipset")
    assert pd._block_command("198.51.100.4") == [
        "ipset", "add", "ips-block", "198.51.100.4", "-exist"]
    assert pd._block_command("2001:db8::7")[2] == "ips-block6"
    assert pd._unblock_command("198.51.100.4") == [
        "ipset", "del", "ips-block", "198.51.100.4"]


def test_a_block_made_by_the_other_backend_can_still_be_undone(monkeypatch):
    """The default moved from iptables to ipset. An older iptables block then
    survived `unblock.py --all`, which only looked for the set."""
    monkeypatch.setattr(pd._config, "FIREWALL_BACKEND", "ipset")
    rules = {"198.51.100.4"}

    def runner(cmd, timeout=10):
        if cmd[0] == "ipset":
            return R(1, stderr="The set with the given name does not exist")
        if cmd[1] == "-S":
            return R(0, stdout="".join(
                f'-A INPUT -s {ip}/32 -m comment --comment "IPS Block" -j DROP\n'
                for ip in rules))
        rules.discard(cmd[4])
        return R(0)

    assert pd.list_blocked(runner=runner) == ["198.51.100.4/32"]
    assert pd.unblock_ip("198.51.100.4", runner=runner) is True
    assert pd.list_blocked(runner=runner) == []


def test_a_network_is_never_handed_to_ipset_del(monkeypatch):
    """`ipset del` with a prefix removes every member inside it."""
    monkeypatch.setattr(pd._config, "FIREWALL_BACKEND", "ipset")
    assert [c[0] for c in pd._unblock_commands("198.51.100.0/24")] == ["iptables"]
    assert [c[0] for c in pd._unblock_commands("2001:db8::/64")] == ["ip6tables"]
    assert pd._unblock_commands("198.51.100.4/32")[0] == [
        "ipset", "del", "ips-block", "198.51.100.4"]


def test_a_missing_tool_holds_no_block_but_no_tool_at_all_is_an_error(monkeypatch):
    monkeypatch.setattr(pd._config, "FIREWALL_BACKEND", "ipset")

    def only_iptables(cmd, timeout=10):
        if cmd[0] != "iptables":
            raise FileNotFoundError(cmd[0])
        return R(0)

    def nothing(cmd, timeout=10):
        raise FileNotFoundError(cmd[0])

    assert pd.list_blocked(runner=only_iptables) == []
    with pytest.raises(RuntimeError):
        pd.list_blocked(runner=nothing)
    with pytest.raises(RuntimeError):
        pd.unblock_ip("198.51.100.4", runner=nothing)


def test_ipset_setup_creates_a_bounded_set_and_one_rule(monkeypatch):
    monkeypatch.setattr(pd._config, "FIREWALL_BACKEND", "ipset")
    monkeypatch.setattr(pd._config, "BLOCK_TIMEOUT_SECONDS", 3600)
    monkeypatch.setattr(pd._config, "BLOCK_MAX", 1000)
    calls = []

    def run(cmd):
        calls.append(cmd)
        return R(1) if cmd[1] == "-C" else R(0)

    assert pd._ensure_ipset("198.51.100.4", runner=run)
    create = calls[0]
    assert create[:3] == ["ipset", "create", "ips-block"]
    assert create[create.index("timeout") + 1] == "3600"
    assert create[create.index("maxelem") + 1] == "1000"
    insert = calls[2]
    assert insert[:4] == ["iptables", "-I", "INPUT", "1"]
    assert "--match-set" in insert and "ips-block" in insert
    # Second call: nothing re-run.
    assert pd._ensure_ipset("198.51.100.9", runner=run)
    assert len(calls) == 3


def test_ipset_list_output_is_parsed():
    out = ("Name: ips-block\nType: hash:ip\nHeader: family inet timeout 86400\n"
           "Members:\n198.51.100.4 timeout 86311\n198.51.100.9 timeout 12\n")
    assert pd.parse_blocked(out) == ["198.51.100.4", "198.51.100.9"]


def test_an_expired_ipset_block_can_be_blocked_again(monkeypatch):
    monkeypatch.setattr(pd._config, "FIREWALL_BACKEND", "ipset")
    monkeypatch.setattr(pd._config, "BLOCK_TIMEOUT_SECONDS", 1)
    clock = [1000.0]
    monkeypatch.setattr(pd.time, "monotonic", lambda: clock[0])
    pd._mark_blocked("198.51.100.4")
    assert pd._is_blocked("198.51.100.4")
    clock[0] += 2
    assert not pd._is_blocked("198.51.100.4")


# -- conntrack --------------------------------------------------------------

CT_ESTABLISHED = ("tcp      6 431999 ESTABLISHED src=192.0.2.53 dst=198.51.100.1 "
                  "sport=40000 dport=80 src=198.51.100.1 dst=192.0.2.53 [ASSURED]\n")
CT_SYN_ONLY = ("tcp      6 59 SYN_RECV src=192.0.2.53 dst=198.51.100.1 "
               "sport=40000 dport=80\n")
CT_TIME_WAIT = ("tcp      6 119 TIME_WAIT src=192.0.2.53 dst=198.51.100.1 "
                "sport=40000 dport=80 [ASSURED]\n")


@pytest.mark.parametrize("output,expected", [
    (CT_ESTABLISHED, True),
    (CT_TIME_WAIT, True),
    (CT_SYN_ONLY, False),
    ("", False),
])
def test_handshake_is_read_from_conntrack(output, expected):
    assert pd._handshake_completed("192.0.2.53", runner=lambda c: R(0, output)) is expected


def test_conntrack_missing_is_unknown_not_false():
    def missing(cmd):
        raise FileNotFoundError("conntrack")
    assert pd._handshake_completed("192.0.2.53", runner=missing) is None


def test_ipv6_conntrack_query_names_the_family():
    seen = []
    pd._handshake_completed("2001:db8::7", runner=lambda c: seen.append(c) or R(0, ""))
    assert seen[0][:4] == ["conntrack", "-L", "-f", "ipv6"]


def test_a_spoofed_source_is_not_blocked(monkeypatch):
    monkeypatch.setattr(pd._config, "CONNTRACK_CHECK", "auto")
    monkeypatch.setattr(pd, "_handshake_completed", lambda ip, **kw: False)
    ran = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: ran.append(cmd) or R(0))
    pd._execute_block("192.0.2.53", "SQLi", 80, 0.01)
    assert ran == []
    assert not pd._is_blocked("192.0.2.53")


def test_a_confirmed_source_is_blocked(monkeypatch):
    monkeypatch.setattr(pd._config, "CONNTRACK_CHECK", "auto")
    monkeypatch.setattr(pd, "_handshake_completed", lambda ip, **kw: True)
    monkeypatch.setattr(pd, "_firewall_rule_exists", lambda ip, **kw: False)
    ran = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: ran.append(cmd) or R(0))
    pd._execute_block("192.0.2.54", "SQLi", 80, 0.01)
    assert ran and ran[0][0] == "iptables"
    assert pd._is_blocked("192.0.2.54")


@pytest.mark.parametrize("mode,blocked", [("auto", True), ("on", False)])
def test_unavailable_conntrack_follows_the_mode(monkeypatch, mode, blocked):
    monkeypatch.setattr(pd._config, "CONNTRACK_CHECK", mode)
    monkeypatch.setattr(pd, "_handshake_completed", lambda ip, **kw: None)
    monkeypatch.setattr(pd, "_firewall_rule_exists", lambda ip, **kw: False)
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: R(0))
    pd._execute_block("192.0.2.55", "SQLi", 80, 0.01)
    assert pd._is_blocked("192.0.2.55") is blocked


# -- the exact flow, not any flow from the address ---------------------------

def test_conntrack_query_names_the_matching_flow():
    """Any flow from the address used to count as proof. The operator's own
    address always has one (admin SSH, the SIEM pull), so spoofed ACKs "from"
    it could get the operator firewalled off the box."""
    seen = []
    pd._handshake_completed("192.0.2.53", runner=lambda c: seen.append(c) or R(0, ""),
                            src_port=40000, dst_port=80)
    assert seen[0] == ["conntrack", "-L", "-p", "tcp", "-s", "192.0.2.53",
                       "--sport", "40000", "--dport", "80"]


def test_a_picked_up_flow_without_assured_is_not_proof():
    """nf_conntrack_tcp_loose=1 (the default) turns a lone mid-stream ACK
    into an ESTABLISHED entry. Only [ASSURED] says the reply direction was
    seen."""
    loose = ("tcp      6 300 ESTABLISHED src=192.0.2.53 dst=198.51.100.1 "
             "sport=40000 dport=80 [UNREPLIED] src=198.51.100.1 dst=192.0.2.53\n")
    assert pd.handshake_in(loose) is False
    reset = ("tcp      6 9 CLOSE src=192.0.2.53 dst=198.51.100.1 "
             "sport=40000 dport=80 src=198.51.100.1 dst=192.0.2.53\n")
    assert pd.handshake_in(reset) is False
    # ASSURED too, once a forger has guessed an ACK inside conntrack's window.
    closed = ("tcp      6 9 CLOSE src=192.0.2.53 dst=198.51.100.1 "
              "sport=40000 dport=80 [ASSURED]\n")
    assert pd.handshake_in(closed) is False


def test_the_block_carries_ports_to_the_check(monkeypatch):
    seen = {}
    monkeypatch.setattr(pd._config, "CONNTRACK_CHECK", "auto")

    def check(ip, **kw):
        seen.update(kw)
        return False
    monkeypatch.setattr(pd, "_handshake_completed", check)
    pd._execute_block("192.0.2.56", "SQLi", 80, 0.01, src_port=40001)
    assert seen == {"src_port": 40001, "dst_port": 80}


def test_an_unconfirmed_source_is_not_requeued_at_once(monkeypatch):
    monkeypatch.setattr(pd._config, "CONNTRACK_CHECK", "auto")
    monkeypatch.setattr(pd, "_handshake_completed", lambda ip, **kw: False)
    pd._unconfirmed_until.clear()
    pd._execute_block("192.0.2.57", "SQLi", 80, 0.01, src_port=1)
    enqueued = []
    monkeypatch.setattr(pd, "_ensure_blocker_started", lambda: None)
    monkeypatch.setattr(pd._block_queue, "put_nowait", lambda item: enqueued.append(item))
    pd.block_ip("192.0.2.57", port=80, src_port=2)
    assert enqueued == []
    pd._unconfirmed_until.clear()


def test_the_block_queue_is_bounded_and_drops_on_overflow(monkeypatch):
    import queue as _q
    monkeypatch.setattr(pd, "_ensure_blocker_started", lambda: None)
    small = _q.Queue(maxsize=2)
    monkeypatch.setattr(pd, "_block_queue", small)
    monkeypatch.setattr(pd, "_block_queue_dropped", 0)
    for i in range(5):
        pd.block_ip(f"192.0.2.{100 + i}", port=80)
    assert small.qsize() == 2
    assert pd._block_queue_dropped == 3


def test_an_allowlisted_address_never_reaches_the_firewall(monkeypatch):
    monkeypatch.setattr(pd._config, "is_allowed", lambda ip: ip == "192.0.2.58")
    ran = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: ran.append(cmd) or R(0))
    pd._execute_block("192.0.2.58", "SQLi", 80, 0.01)
    assert ran == []

"""Tests for logging and firewall-response logic."""
import subprocess
import types

import pytest

import Handling.post_detection as pd


@pytest.fixture(autouse=True)
def _plain_iptables_no_conntrack(monkeypatch):
    """These tests are about the iptables path. The conntrack check and the
    ipset backend have their own tests in test_firewall_backends.py."""
    monkeypatch.setattr(pd._config, "CONNTRACK_CHECK", "off")
    monkeypatch.setattr(pd._config, "FIREWALL_BACKEND", "iptables")


def test_log_event_writes_formatted_forensic_fields(tmp_path, monkeypatch, capsys):
    log_file = tmp_path / "events.log"
    monkeypatch.setattr(pd, "LOG_FILE", str(log_file))

    pd.log_event(
        "Detected SQLi",
        event_type="ALERT",
        src_ip="10.0.0.5",
        attack_type="SQLi",
        port=80,
        response_time=0.012,
    )

    written = log_file.read_text(encoding="utf-8")
    assert "[ALERT] Detected SQLi" in written
    assert "SRC_IP: 10.0.0.5" in written
    assert "ATTACK: SQLi" in written
    assert "PORT: 80" in written
    assert "RESPONSE_TIME: 12.00ms" in written


def test_log_event_omits_absent_optional_fields(tmp_path, monkeypatch):
    log_file = tmp_path / "events.log"
    monkeypatch.setattr(pd, "LOG_FILE", str(log_file))

    pd.log_event("startup", event_type="INFO")

    written = log_file.read_text(encoding="utf-8")
    assert "[INFO] startup" in written
    assert "SRC_IP" not in written
    assert "ATTACK" not in written


def test_block_command_uses_iptables_on_posix(monkeypatch):
    monkeypatch.setattr(pd, "_IS_WINDOWS", False)
    cmd = pd._block_command("1.2.3.4")
    assert cmd[0] == "iptables"
    assert "1.2.3.4" in cmd


def test_block_command_uses_netsh_on_windows(monkeypatch):
    monkeypatch.setattr(pd, "_IS_WINDOWS", True)
    cmd = pd._block_command("1.2.3.4")
    assert cmd[0] == "netsh"
    assert any("remoteip=1.2.3.4" == part for part in cmd)


def test_firewall_rule_exists_reflects_return_code(monkeypatch):
    monkeypatch.setattr(pd, "_IS_WINDOWS", False)

    def fake_run(cmd, **kwargs):
        return types.SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert pd._firewall_rule_exists("1.2.3.4") is True

    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: types.SimpleNamespace(returncode=1))
    assert pd._firewall_rule_exists("1.2.3.4") is False


def test_block_ip_enqueues_new_ip(monkeypatch):
    enqueued = []
    monkeypatch.setattr(pd, "_ensure_blocker_started", lambda: None)
    monkeypatch.setattr(pd._block_queue, "put_nowait", lambda item: enqueued.append(item))

    pd.block_ip("203.0.113.7", attack_type="SQLi", port=80)
    assert len(enqueued) == 1
    assert enqueued[0][0] == "203.0.113.7"


def test_block_ip_skips_already_blocked_ip(monkeypatch):
    enqueued = []
    monkeypatch.setattr(pd, "_ensure_blocker_started", lambda: None)
    monkeypatch.setattr(pd._block_queue, "put_nowait", lambda item: enqueued.append(item))
    pd._mark_blocked("203.0.113.8")

    pd.block_ip("203.0.113.8")
    assert enqueued == []


def test_execute_block_installs_rule_and_marks_blocked(tmp_path, monkeypatch):
    monkeypatch.setattr(pd, "LOG_FILE", str(tmp_path / "e.log"))
    monkeypatch.setattr(pd, "_firewall_rule_exists", lambda ip: False)
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return types.SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", fake_run)

    pd._execute_block("198.51.100.4", "SQLi", 80, 0.01)
    assert pd._is_blocked("198.51.100.4") is True
    assert len(calls) == 1


def test_execute_block_does_not_mark_when_firewall_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(pd, "LOG_FILE", str(tmp_path / "e.log"))
    monkeypatch.setattr(pd, "_firewall_rule_exists", lambda ip: False)
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: types.SimpleNamespace(returncode=1))

    pd._execute_block("198.51.100.5", "SQLi", 80, 0.01)
    assert pd._is_blocked("198.51.100.5") is False


# ---------------------------------------------------------------------------
# Undoing a block
# ---------------------------------------------------------------------------

class _FakeResult:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def test_unblock_removes_the_rule_block_installs(monkeypatch):
    """The two commands must be inverses. If they drift, the IPS installs
    rules it cannot remove -- which is the state it shipped in."""
    for windows in (True, False):
        monkeypatch.setattr(pd, "_IS_WINDOWS", windows)
        install = pd._block_command("198.51.100.4")
        remove = pd._unblock_command("198.51.100.4")
        if windows:
            assert install[:4] == ["netsh", "advfirewall", "firewall", "add"]
            assert remove[:5] == ["netsh", "advfirewall", "firewall",
                                  "delete", "rule"]
            name = f"name={pd._rule_name('198.51.100.4')}"
            assert name in install and name in remove, (install, remove)
        else:
            # Inserted at the top: appended after ufw's ACCEPTs it never fires.
            assert install[:4] == ["iptables", "-I", "INPUT", "1"]
            assert remove[:2] == ["iptables", "-D"]
            # Position ("1") is an -I argument, not part of the rule spec.
            assert [install[2]] + install[4:] == remove[2:], \
                "the rule spec must be identical"


@pytest.mark.parametrize("windows,output,expected", [
    # The POSIX fixture now contains FOUR rules the operator installed and
    # two the IPS did. That is the whole point: the previous fixture held
    # only rules the IPS would have added, so a parser matching "any line
    # with -s and DROP" looked correct. On a real host it reported three
    # addresses it had never blocked, and `unblock.py --all` would have
    # deleted the operator's rule for 192.168.1.50.
    (False,
     "-A INPUT -i lo -j ACCEPT\n"
     "-A INPUT -s 10.0.0.0/8 -j DROP\n"
     "-A INPUT -s 192.168.1.50/32 -j DROP\n"
     "-A INPUT -p tcp --dport 22 -s 203.0.113.5/32 -j DROP\n"
     '-A INPUT -s 198.51.100.4/32 -j DROP -m comment --comment "IPS Block"\n'
     '-A INPUT -s 192.0.2.9/32 -j DROP -m comment --comment "IPS Block"\n',
     ["198.51.100.4/32", "192.0.2.9/32"]),
    # Nothing of ours present: an operator's DROP rules must not be claimed.
    (False,
     "-A INPUT -s 10.0.0.0/8 -j DROP\n"
     "-A INPUT -i lo -j ACCEPT\n",
     []),
    # The prefix is preserved. Stripping "/8" produced a /32 whose `-D` could
    # never match the /8 rule it came from, so removal reported success and
    # did nothing.
    (False,
     '-A INPUT -s 172.16.0.0/12 -j DROP -m comment --comment "IPS Block"\n',
     ["172.16.0.0/12"]),
    # netsh output, as `show rule name=all` prints it. Already scoped by the
    # rule name, which is why the Windows branch was never wrong.
    (True,
     "Rule Name:                            IPS Block 198.51.100.4\n"
     "----------------------------------------------------------------------\n"
     "Enabled:                              Yes\n"
     "Direction:                            In\n"
     "Action:                               Block\n"
     "\n"
     "Rule Name:                            Core Networking - DNS (UDP-Out)\n"
     "Enabled:                              Yes\n"
     "\n"
     "Rule Name:                            IPS Block 192.0.2.9\n"
     "Action:                               Block\n",
     ["198.51.100.4", "192.0.2.9"]),
    (True, "Rule Name:   Core Networking - DNS (UDP-Out)\n", []),
])
def test_parse_blocked_reads_the_firewalls_own_output(monkeypatch, windows,
                                                      output, expected):
    """Parsed from the firewall, not from in-process state: the rules outlive
    the process that installed them, which is the entire reason this is
    needed. And only OUR rules -- identified by the comment the install
    stamps on them."""
    monkeypatch.setattr(pd, "_IS_WINDOWS", windows)
    assert pd.parse_blocked(output) == expected


def test_install_and_removal_specs_are_identical():
    """`iptables -D` matches on the whole rule, so a removal that omits any
    part of the install spec -- the comment, a port match -- silently fails.
    """
    import pytest as _pytest

    for windows in (False,):
        install = pd._block_command("198.51.100.4")
        remove = pd._unblock_command("198.51.100.4")
        assert pd.RULE_COMMENT in " ".join(install)
        assert pd.RULE_COMMENT in " ".join(remove)
        # The position after -I INPUT is not part of the spec -D matches on.
        assert [install[2]] + install[4:] == remove[2:], (install, remove)


def test_a_failed_removal_keeps_the_address_marked_blocked(monkeypatch):
    """It used to discard the in-process record before checking the return
    code, so a removal that failed on permissions cleared the IPS's memory
    while the firewall rule stood -- and the IPS would then never re-block
    that address."""
    monkeypatch.setattr(pd, "_IS_WINDOWS", False)
    pd.BLOCKED_IPS.add("198.51.100.4")
    try:
        def runner(cmd, timeout=10):
            return _FakeResult(returncode=4, stderr="Permission denied")

        import pytest as _pytest
        with _pytest.raises(RuntimeError):
            pd.unblock_ip("198.51.100.4", runner=runner)
        assert "198.51.100.4" in pd.BLOCKED_IPS, (
            "a failed removal must not clear the record")
    finally:
        pd.BLOCKED_IPS.discard("198.51.100.4")


def test_unblock_is_idempotent(monkeypatch):
    """Removing a rule that is not there is success. Anyone cleaning up after
    a live run should not have to know which addresses are still blocked."""
    monkeypatch.setattr(pd, "_IS_WINDOWS", False)
    calls = []

    def runner(cmd, timeout=10):
        calls.append(cmd)
        return _FakeResult(
            returncode=1,
            stderr="iptables: Bad rule (does a matching rule exist in that chain?)")

    assert pd.unblock_ip("198.51.100.4", runner=runner) is False
    assert calls, "the command was never run"


def test_unblock_raises_on_a_real_failure(monkeypatch):
    """A permission error must not read as 'already gone'. Reporting success
    there would leave a block in place and tell the operator it was clear."""
    monkeypatch.setattr(pd, "_IS_WINDOWS", False)

    def runner(cmd, timeout=10):
        return _FakeResult(returncode=4,
                           stderr="iptables: Permission denied (you must be root)")

    with pytest.raises(RuntimeError, match="Permission denied"):
        pd.unblock_ip("198.51.100.4", runner=runner)


def test_unblock_clears_the_in_process_cache(monkeypatch):
    """Otherwise the IPS keeps thinking an address is blocked and never
    re-blocks it after a genuine unblock."""
    monkeypatch.setattr(pd, "_IS_WINDOWS", False)
    pd.BLOCKED_IPS.add("198.51.100.4")
    try:
        pd.unblock_ip(
            "198.51.100.4", runner=lambda cmd, timeout=10: _FakeResult(0))
        assert "198.51.100.4" not in pd.BLOCKED_IPS
    finally:
        pd.BLOCKED_IPS.discard("198.51.100.4")


def test_list_blocked_reports_a_failure_rather_than_an_empty_list(monkeypatch):
    """"Nothing is blocked" and "I could not look" must not be the same
    answer -- the second is how an operator concludes a cleanup worked."""
    monkeypatch.setattr(pd, "_IS_WINDOWS", False)

    def runner(cmd, timeout=10):
        return _FakeResult(returncode=3, stderr="Permission denied")

    with pytest.raises(RuntimeError, match="could not read firewall rules"):
        pd.list_blocked(runner=runner)

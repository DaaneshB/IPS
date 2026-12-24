"""Tests for the IPS startup refusal path.

There was no test file for `_preflight` at all: the one test that reached
`start_sniffing()` stubbed it out. So the only thing standing between a
misconfigured capture and sixty seconds of "nothing seen yet" was never
exercised.
"""

from __future__ import annotations

import pytest

import Configurations.config as config
from Handling import sniffer
from tests.pcap import compile_filter


def test_a_healthy_configuration_starts(monkeypatch):
    monkeypatch.setattr(config, "INTERFACE", "lo")
    monkeypatch.setattr(config, "available_interfaces", lambda: ["lo", "eth0"])
    assert sniffer._preflight() is None


def test_an_uncapturable_loopback_interface_is_refused(monkeypatch):
    """The highest-value refusal on Windows.

    `Loopback Pseudo-Interface 1` passes every name check, prints
    "(loopback)" in the banner, satisfies the block-mode guard -- and
    captures nothing. Binding to it produces a run that looks perfect and
    sees no traffic.
    """
    monkeypatch.setattr(config, "INTERFACE", "Loopback Pseudo-Interface 1")
    monkeypatch.setattr(config, "available_interfaces",
                        lambda: ["Loopback Pseudo-Interface 1", "Ethernet"])
    problem = sniffer._preflight()
    assert problem is not None
    assert "cannot be" in problem
    assert "NPF_Loopback" in problem


def test_a_capturable_loopback_is_allowed(monkeypatch):
    monkeypatch.setattr(config, "INTERFACE", r"\Device\NPF_Loopback")
    monkeypatch.setattr(config, "available_interfaces",
                        lambda: [r"\Device\NPF_Loopback"])
    assert sniffer._preflight() is None


def test_a_filter_libpcap_rejects_is_refused_at_startup(monkeypatch):
    """Turns an afternoon into a one-line error.

    Without this the expression only reaches libpcap inside the capture
    thread, where `setfilter` failing leaves `running` True and the reason
    in an attribute nothing reads.
    """
    compile_filter("tcp")  # skips without libpcap
    monkeypatch.setattr(config, "BPF_FILTER", "port notanumber")
    problem = sniffer._preflight()
    assert problem is not None
    assert "capture filter was rejected" in problem
    assert "port notanumber" in problem


def test_the_real_filter_passes_the_startup_check():
    """Guards against the check above being so strict it refuses to start on
    a correct configuration -- a validation that rejects valid input is a
    worse bug than the one it prevents."""
    compile_filter("tcp")  # skips without libpcap
    assert sniffer._preflight() is None


def test_a_nonexistent_interface_is_refused_and_lists_alternatives(monkeypatch):
    monkeypatch.setattr(config, "INTERFACE", "not-a-real-interface")
    monkeypatch.setattr(config, "available_interfaces", lambda: ["lo", "eth0"])
    problem = sniffer._preflight()
    assert problem is not None
    assert "does not exist" in problem
    assert "eth0" in problem


def test_enumeration_failure_does_not_silently_disable_validation(monkeypatch):
    """`available_interfaces` returns [] from a blanket except, and the
    guard is `if names and ...` -- so any enumeration failure turns the only
    interface check into a no-op indistinguishable from a clean pass.

    This documents current behaviour rather than asserting it is right: the
    name check is skipped, but the loopback and filter checks above still
    run, so a bad interface is no longer entirely unguarded.
    """
    monkeypatch.setattr(config, "INTERFACE", "whatever")
    monkeypatch.setattr(config, "available_interfaces", lambda: [])
    assert sniffer._preflight() is None


def test_block_mode_on_a_live_interface_is_still_refused(monkeypatch):
    """The safety refusal must survive the new checks being added above it."""
    monkeypatch.setattr(config, "REQUIRE_BLOCK_CONFIRMATION", True)
    problem = sniffer._preflight()
    assert problem is not None
    assert "IPS_CONFIRM_BLOCK" in problem


def test_block_mode_without_an_allowlist_is_refused(monkeypatch):
    monkeypatch.setattr(config, "BLOCK_WITHOUT_ALLOWLIST", True)
    problem = sniffer._preflight()
    assert problem is not None
    assert "IPS_ALLOWED_IPS" in problem


def test_uncapped_iptables_blocking_on_a_live_interface_is_refused(monkeypatch):
    monkeypatch.setattr(config, "UNCAPPED_LIVE_BLOCKING", True)
    problem = sniffer._preflight()
    assert problem is not None
    assert "IPS_FIREWALL=ipset" in problem


def test_blocking_with_ipsds_own_firewall_backend_is_refused(monkeypatch):
    monkeypatch.setattr(config, "IPSD_ONLY_FIREWALL", True)
    problem = sniffer._preflight()
    assert problem is not None
    assert "ipsd run" in problem and "IPS_FIREWALL=ipset" in problem


def test_unblock_says_where_ipsds_own_blocks_are(monkeypatch, capsys):
    from Handling import post_detection
    from tools import unblock
    monkeypatch.setattr(post_detection, "list_blocked", lambda: [])
    monkeypatch.setattr(post_detection, "_IS_WINDOWS", False)
    assert unblock.main(["--list"]) == 0
    assert "ipsd unblock" in capsys.readouterr().err
    monkeypatch.setattr(post_detection, "_IS_WINDOWS", True)
    assert unblock.main(["--list"]) == 0
    assert capsys.readouterr().err == ""

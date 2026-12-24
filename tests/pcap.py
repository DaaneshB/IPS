"""For the tests that compile a capture filter."""

from __future__ import annotations

import os

import pytest


def compile_filter(expression: str, linktype: int = 1):
    """scapy's `compile_filter`, or skip where libpcap/Npcap is missing.

    scapy imports without the library and raises ImportError only when it is
    called, so a guard around the import never skips anything.
    """
    common = pytest.importorskip("scapy.arch.common")
    try:
        common.compile_filter("tcp", linktype=1)
    except ImportError as exc:
        if os.environ.get("IPS_REQUIRE_PCAP"):  # CI installs it on Linux
            pytest.fail(str(exc))
        pytest.skip(str(exc))
    return common.compile_filter(expression, linktype=linktype)

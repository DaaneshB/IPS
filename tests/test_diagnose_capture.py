"""The diagnostic must not itself report a false cause.

It exists to end guessing, so a wrong verdict from it is worse than no tool
at all. These pin each verdict branch against injected capture results.
"""

from __future__ import annotations

import pytest

from tests.pcap import compile_filter
from tools import diagnose_capture as diag


@pytest.fixture
def capture(monkeypatch):
    """Inject (total, on_port, error) per call, in order."""
    def _install(*results):
        queue = list(results)
        monkeypatch.setattr(diag, "_capture", lambda *a, **k: queue.pop(0))
    return _install


def test_a_startup_error_is_the_verdict(capture, capsys):
    capture((0, 0, "ValueError: Interface 'x' not found !"),
            (0, 0, "ValueError: Interface 'x' not found !"))
    assert diag.main(["--port", "3000"]) == 2
    assert "could not start" in capsys.readouterr().out


def test_nothing_at_all_points_at_privileges(capture, capsys):
    capture((0, 0, None), (0, 0, None))
    assert diag.main(["--port", "3000"]) == 1
    assert "even unfiltered" in capsys.readouterr().out


def test_traffic_absent_on_the_port_points_away_from_the_filter(capture, capsys):
    """The Docker/VM case: loopback capture works, the port is simply not on
    it. Blaming the filter here would send the reader down the wrong path
    entirely."""
    capture((120, 0, None), (40, 0, None))
    assert diag.main(["--port", "3000"]) == 1
    out = capsys.readouterr().out
    assert "not crossing this interface" in out
    assert "Docker" in out
    assert "FILTER IS EXCLUDING" not in out


def test_filtered_zero_but_unfiltered_nonzero_blames_the_filter(capture, capsys):
    capture((120, 18, None), (90, 0, None))
    assert diag.main(["--port", "3000"]) == 1
    assert "FILTER IS EXCLUDING EVERYTHING" in capsys.readouterr().out


def test_a_working_capture_says_so_and_points_downstream(capture, capsys):
    capture((120, 18, None), (100, 18, None))
    assert diag.main(["--port", "3000"]) == 0
    out = capsys.readouterr().out
    assert "Capture works" in out
    assert "downstream of capture" in out


def test_the_real_filter_is_reported_as_compiling():
    """Regression: the first version called len() on a ctypes pointer, which
    raised, and the handler reported a perfectly good filter as rejected --
    the same false-cause failure this tool exists to prevent."""
    import Configurations.config as config
    program = compile_filter(config.BPF_FILTER)
    assert program.bf_len > 0


def test_a_missing_library_is_not_blamed_on_the_filter(capture, capsys, monkeypatch):
    def no_libpcap(*args, **kwargs):
        raise ImportError("libpcap is not available")
    monkeypatch.setattr("scapy.arch.common.compile_filter", no_libpcap)
    capture((0, 0, "RuntimeError: no library"), (0, 0, "RuntimeError: no library"))
    assert diag.main(["--port", "3000"]) == 2
    out = capsys.readouterr().out
    assert "not checked -- libpcap is not available" in out
    assert "IPS_EXTRA_PORTS" not in out
    assert "could not start" in out


def test_a_rejected_filter_is_blamed(capsys, monkeypatch):
    def rejected(*args, **kwargs):
        raise ValueError("syntax error")
    monkeypatch.setattr("scapy.arch.common.compile_filter", rejected)
    assert diag.main(["--port", "3000"]) == 2
    out = capsys.readouterr().out
    assert "NO -- ValueError: syntax error" in out
    assert "IPS_EXTRA_PORTS" in out

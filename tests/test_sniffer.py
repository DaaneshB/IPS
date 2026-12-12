import pytest


def test_a_capture_that_ends_instantly_with_nothing_is_reported(capsys):
    """The silent-exit guard.

    `timeout: 0` survived because the shutdown summary it produced was
    indistinguishable from a real one -- same banner, same fields, just
    zeroes. Nothing in the output pointed at the capture, so the operator
    read "0 packets" as "a quiet network".
    """
    from Handling import sniffer

    sniffer._warn_if_capture_never_started(
        {"packets_processed": 0}, elapsed=0.01, interrupted=False, captured=0)
    err = capsys.readouterr().err
    assert "inspected no packets" in err
    assert "capture filter excludes everything" in err


def test_ctrl_c_on_an_unfiltered_capture_is_not_reported(monkeypatch, capsys):
    """With no filter in force, zero packets on an idle interface is
    ordinary and warning about it would be noise."""
    from Handling import sniffer

    monkeypatch.setattr(sniffer.config, "BPF_FILTER", "")
    sniffer._warn_if_capture_never_started(
        {"packets_processed": 0}, elapsed=0.01, interrupted=True, captured=0)
    assert capsys.readouterr().err == ""


def test_ctrl_c_on_a_filtered_capture_that_saw_nothing_IS_reported(capsys):
    """Deliberately different from the unfiltered case.

    "I gave up after a minute of silence" is precisely the situation that
    needs the message: a filter excluding everything looks exactly like a
    quiet network, and the operator stopping it by hand is not evidence that
    the run was healthy.
    """
    from Handling import sniffer

    sniffer._warn_if_capture_never_started(
        {"packets_processed": 0}, elapsed=60.0, interrupted=True, captured=0)
    assert "inspected no packets" in capsys.readouterr().err


def test_a_long_run_that_inspected_nothing_IS_reported(capsys):
    """Replaces a test that asserted the opposite.

    The old version required silence for a 600-second run with zero packets,
    on the reasoning that only a fast unprompted return is suspicious. That
    is exactly the user-visible failure: a capture that died instantly leaves
    `running` True, so the wait loop spins for the full duration and the old
    predicate treated the length as proof of health. A long run that
    inspected nothing with a filter in force is the bug, not a quiet
    network.
    """
    from Handling import sniffer

    sniffer.metrics.reset()
    sniffer._warn_if_capture_never_started(
        {"packets_processed": 0}, elapsed=600.0, interrupted=False, captured=0)
    assert "inspected no packets" in capsys.readouterr().err


def test_a_short_run_that_saw_traffic_is_not_reported(capsys):
    from Handling import sniffer

    sniffer._warn_if_capture_never_started(
        {"packets_processed": 12}, elapsed=0.01, interrupted=False)
    assert capsys.readouterr().err == ""


# --- heartbeat and interruptible wait ---------------------------------------

class _FakeSniffer:
    """Stands in for AsyncSniffer: `running` until told otherwise."""

    def __init__(self, stop_after: float):
        self._deadline = __import__("time").monotonic() + stop_after

    @property
    def running(self) -> bool:
        import time as _t
        return _t.monotonic() < self._deadline


def test_the_heartbeat_prints_on_its_interval(monkeypatch, capsys):
    from Handling import sniffer

    monkeypatch.setattr(sniffer.config, "HEARTBEAT_SECONDS", 0.1)
    sniffer._wait_for_capture(_FakeSniffer(stop_after=0.55))

    beats = [line for line in capsys.readouterr().out.splitlines() if "sniffing" in line]
    # ~5 expected in 0.55s; assert a range, because asserting an exact count
    # makes this fail on a loaded machine for no useful reason.
    assert 3 <= len(beats) <= 7, beats


def test_the_heartbeat_says_so_when_nothing_has_been_seen(capsys):
    """"Running" and "running but seeing nothing" are different situations
    and should not need the shutdown summary to tell apart."""
    from Handling import sniffer

    sniffer.metrics.reset()
    sniffer._print_heartbeat()
    out = capsys.readouterr().out
    assert "sniffing" in out
    assert "nothing seen yet" in out


def test_the_heartbeat_can_be_turned_off(monkeypatch, capsys):
    from Handling import sniffer

    monkeypatch.setattr(sniffer.config, "HEARTBEAT_SECONDS", 0)
    sniffer._wait_for_capture(_FakeSniffer(stop_after=0.4))
    assert "sniffing" not in capsys.readouterr().out


def test_the_wait_loop_returns_when_the_sniffer_stops(monkeypatch):
    """It must not outlive the capture thread -- otherwise Ctrl+C is the only
    way out, which is the bug this replaced."""
    import time as _t
    from Handling import sniffer

    monkeypatch.setattr(sniffer.config, "HEARTBEAT_SECONDS", 10)
    began = _t.monotonic()
    sniffer._wait_for_capture(_FakeSniffer(stop_after=0.3))
    assert _t.monotonic() - began < 2.0


def test_the_wait_loop_lets_keyboardinterrupt_through(monkeypatch):
    """The whole point: the main thread stays in Python so SIGINT is
    delivered promptly instead of waiting on a native pcap read."""
    import time as _t
    from Handling import sniffer

    monkeypatch.setattr(sniffer.config, "HEARTBEAT_SECONDS", 10)

    class _Interrupting(_FakeSniffer):
        def __init__(self):
            super().__init__(stop_after=5)
            self._calls = 0

        @property
        def running(self):
            self._calls += 1
            if self._calls > 2:
                raise KeyboardInterrupt
            return True

    with pytest.raises(KeyboardInterrupt):
        sniffer._wait_for_capture(_Interrupting())


def test_a_backlog_is_not_reported_as_nothing_seen(monkeypatch, capsys):
    """`packets_processed` counts what the workers finished. A queue depth
    above zero means packets are arriving, so claiming none have been seen
    would contradict the number printed beside it and point the operator at
    the capture when the problem is downstream."""
    from Handling import sniffer

    monkeypatch.setattr(sniffer._packet_queue, "qsize", lambda: 7)
    sniffer._print_heartbeat()
    out = capsys.readouterr().out
    assert "7 queued" in out
    assert "nothing seen yet" not in out


def test_asyncsniffer_is_never_constructed_with_a_timeout(monkeypatch):
    """scapy rejects `timeout` on AsyncSniffer by presence, not by value.

    Some versions raise ValueError("'timeout' isn't supported with
    AsyncSniffer") the moment the keyword appears -- `timeout=None` included.
    Others accept and ignore it. Passing it therefore works on one machine
    and crashes on startup on another, which is exactly what happened: it
    was verified against a scapy that tolerated it and shipped to one that
    did not.

    Asserted on the call rather than on scapy's behaviour so the guarantee
    holds whichever version is installed.
    """
    from Handling import sniffer

    seen = {}

    class _Recorder:
        def __init__(self, *args, **kwargs):
            seen.update(kwargs)
            self.running = False

        def start(self): pass
        def stop(self): pass

    monkeypatch.setattr(sniffer, "AsyncSniffer", _Recorder)
    monkeypatch.setattr(sniffer, "_preflight", lambda: None)
    monkeypatch.setattr(sniffer, "_print_startup_banner", lambda: None)
    monkeypatch.setattr(sniffer.config, "HEARTBEAT_SECONDS", 0)

    sniffer.start_sniffing()

    assert "timeout" not in seen, (
        "AsyncSniffer must not receive a timeout kwarg; enforce it in the "
        "wait loop instead")
    assert "iface" in seen and "prn" in seen


def test_the_wait_loop_enforces_a_numeric_timeout(monkeypatch):
    """Since scapy no longer gets the timeout, the loop must honour it --
    otherwise setting one would silently mean 'run forever'."""
    import time as _t
    from Handling import sniffer

    monkeypatch.setattr(sniffer.config, "HEARTBEAT_SECONDS", 0)

    class _Forever:
        running = True

    began = _t.monotonic()
    sniffer._wait_for_capture(_Forever(), timeout=0.5)
    elapsed = _t.monotonic() - began
    assert 0.4 <= elapsed <= 2.0, elapsed


def test_no_timeout_means_run_until_stopped(monkeypatch):
    from Handling import sniffer

    monkeypatch.setattr(sniffer.config, "HEARTBEAT_SECONDS", 0)
    sniffer._wait_for_capture(_FakeSniffer(stop_after=0.3), timeout=None)


# --- capture-liveness detection -------------------------------------------
#
# The defect these cover: AsyncSniffer sets `running = True` as the FIRST
# statement of its thread body -- before the interface is resolved, before
# the pcap socket is opened, before the BPF filter is installed. If the
# thread then raises, `running` stays True forever and the sole record is
# `.exception`. A capture that died in its first millisecond was therefore
# indistinguishable from a quiet network: heartbeats printed "sniffing",
# "nothing seen yet", and a clean shutdown summary, for 60 seconds.


def test_scapy_still_leaves_running_true_when_the_thread_dies():
    """Pins the upstream contract every fix here rests on.

    An unresolvable interface name raises inside `resolve_iface`, before any
    pcap call -- so this needs no capture device, no root, and works
    identically on Linux and Windows CI. If a future scapy starts clearing
    `running` on failure, this fails and tells us the guard can be
    simplified rather than letting it silently become dead code.
    """
    import time as _t
    from scapy.all import AsyncSniffer

    s = AsyncSniffer(iface="ips-test-no-such-iface-0", filter="tcp",
                     store=False, prn=lambda p: None)
    s.start()
    for _ in range(200):           # poll rather than sleep-and-hope
        if s.exception is not None:
            break
        _t.sleep(0.02)

    assert s.exception is not None, "scapy no longer records startup errors"
    assert s.running is True, (
        "scapy now clears `running` when the capture thread dies -- "
        "capture_failure() can be simplified")


class _DiesAfterStart:
    """Models scapy exactly: running=True before the socket exists.

    `stop()` re-raises, as scapy >= 2.6 does via `join()`. The variant below
    covers 2.4.5/2.5.0, where `.exception` is the only access path.
    """

    def __init__(self, raise_on_stop=True, message="Cannot set filter: syntax error"):
        self.running = False
        self.exception = None
        self.count = 0
        self.thread = None
        self._raise_on_stop = raise_on_stop
        self._message = message

    def start(self):
        self.running = True                       # scapy sets this first
        self.exception = RuntimeError(self._message)

    def stop(self, join=True):
        if self._raise_on_stop:
            raise self.exception


def test_capture_failure_sees_a_thread_that_died():
    from Handling import sniffer

    s = _DiesAfterStart()
    s.start()
    failure = sniffer.capture_failure(s)
    assert failure is not None
    assert "Cannot set filter" in str(failure)


def test_capture_failure_is_none_for_a_healthy_capture():
    from Handling import sniffer

    class _Healthy:
        running = True
        exception = None
        thread = None
        count = 7

    assert sniffer.capture_failure(_Healthy()) is None


def test_the_wait_loop_returns_the_failure_instead_of_spinning(monkeypatch):
    """The regression test for the whole bug.

    Against the old code this spins until the timeout, printing heartbeats.
    """
    import time as _t
    from Handling import sniffer

    monkeypatch.setattr(sniffer.config, "HEARTBEAT_SECONDS", 0)
    began = _t.monotonic()
    s = _DiesAfterStart()
    s.start()
    failure = sniffer._wait_for_capture(s, timeout=30)
    assert failure is not None, "a dead capture must be reported, not waited on"
    assert _t.monotonic() - began < 2.0, "returned only after the timeout"


def test_a_dead_capture_never_prints_sniffing(monkeypatch, capsys):
    """The heartbeat must not assert liveness it has not verified."""
    from Handling import sniffer

    monkeypatch.setattr(sniffer.config, "HEARTBEAT_SECONDS", 0.05)
    s = _DiesAfterStart()
    s.start()
    sniffer._wait_for_capture(s, timeout=5)
    out = capsys.readouterr().out
    assert "sniffing" not in out
    assert "nothing seen yet" not in out


@pytest.mark.parametrize("raise_on_stop", [True, False])
def test_start_sniffing_reports_the_reason_and_exits_nonzero(
        monkeypatch, capsys, raise_on_stop):
    """Covers both scapy regimes.

    scapy >= 2.6: `stop()` re-raises, and our `except Exception: pass` used
    to discard it. scapy 2.4.5/2.5.0: `stop()` is silent and `.exception` is
    the only path. REQUIREMENTS pins `scapy>=2.4.5`, so both are in scope.
    """
    from Handling import sniffer

    monkeypatch.setattr(sniffer, "AsyncSniffer",
                        lambda **kw: _DiesAfterStart(raise_on_stop=raise_on_stop))
    monkeypatch.setattr(sniffer, "_preflight", lambda: None)
    monkeypatch.setattr(sniffer, "_print_startup_banner", lambda: None)
    monkeypatch.setattr(sniffer.config, "HEARTBEAT_SECONDS", 0)
    sniffer.metrics.reset()

    with pytest.raises(SystemExit) as exit_info:
        sniffer.start_sniffing()

    assert exit_info.value.code != 0, "a capture that never ran must not exit 0"
    err = capsys.readouterr().err
    assert "CAPTURE FAILED" in err
    assert "Cannot set filter" in err


def test_a_rejected_filter_points_at_the_filter(monkeypatch, capsys):
    """The message must name the likely cause, not just the exception."""
    from Handling import sniffer

    monkeypatch.setattr(sniffer.config, "BPF_FILTER", "(tcp or udp) and (port 3000)")
    sniffer._report_capture_failure(RuntimeError("Cannot set filter: bad"))
    err = capsys.readouterr().err
    assert "capture filter was rejected" in err
    assert "port 3000" in err


def test_a_missing_interface_lists_what_exists(monkeypatch, capsys):
    from Handling import sniffer

    monkeypatch.setattr(sniffer.config, "available_interfaces",
                        lambda: ["lo", "eth0"])
    sniffer._report_capture_failure(ValueError("Interface 'nope' not found !"))
    err = capsys.readouterr().err
    assert "does not exist" in err
    assert "eth0" in err

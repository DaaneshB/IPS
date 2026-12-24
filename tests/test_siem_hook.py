"""The SIEM hook must never be able to break the IPS.

That is the whole contract of the integration: soc-platform is an optional
consumer of this sensor, never a dependency of it. These tests exist because
"it works on my machine where soc_core happens to be installed" is exactly the
failure mode that would make the IPS unshippable on its own.
"""
from __future__ import annotations

import os
import subprocess
import sys

import pytest

from Handling import siem


@pytest.fixture(autouse=True)
def _clean_hook(monkeypatch):
    # The hook on, and never a collector that happens to run on this machine.
    monkeypatch.delenv("IPS_SIEM_EMIT", raising=False)
    monkeypatch.setenv("SOC_INGEST_PORT", "1")
    siem.reset()
    yield
    siem.reset()


def _block_soc_core(monkeypatch, counter=None):
    """Make `import soc_core...` fail, simulating a machine without it."""
    import builtins

    real_import = builtins.__import__

    def blocked(name, *args, **kwargs):
        if name.startswith("soc_core"):
            if counter is not None:
                counter.append(name)
            raise ImportError("soc_core not installed")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", blocked)


def test_hook_is_a_no_op_when_soc_core_is_absent(monkeypatch):
    """The normal case for anyone who clones only this repo."""
    monkeypatch.delenv("IPS_SIEM_EMIT", raising=False)
    _block_soc_core(monkeypatch)
    siem.reset()
    assert siem.enabled() is False
    # Must not raise.
    siem.emit_detection(rule={"name": "x", "pattern": "y", "ports": [80]},
                        src_ip="192.0.2.1", dst_port=80)


def test_env_var_disables_the_hook(monkeypatch):
    monkeypatch.setenv("IPS_SIEM_EMIT", "0")
    siem.reset()
    assert siem.enabled() is False


def test_emit_failure_is_swallowed_and_warned_once(monkeypatch, capsys):
    """A SIEM that is down degrades the SIEM, not the sensor. And it must not
    print once per packet -- a storage outage becoming a log flood is its own
    incident."""
    calls = []

    def boom(**kwargs):
        calls.append(kwargs)
        raise RuntimeError("database is locked")

    siem.reset()
    monkeypatch.setattr(siem, "_emit_fn", boom)

    rule = {"name": "x", "pattern": "y", "ports": [80]}
    for _ in range(5):
        siem.emit_detection(rule=rule, src_ip="192.0.2.1", dst_port=80)
    assert siem.flush()

    assert len(calls) == 5, "every call is still attempted"
    assert capsys.readouterr().out.count("[siem]") == 1, "warned exactly once"


def test_import_is_attempted_only_once(monkeypatch):
    """A failed import must not be retried per packet."""
    monkeypatch.delenv("IPS_SIEM_EMIT", raising=False)
    attempts: list[str] = []
    _block_soc_core(monkeypatch, counter=attempts)
    siem.reset()
    for _ in range(10):
        siem.emit_detection(rule={"name": "x", "pattern": "y", "ports": [80]},
                            src_ip="192.0.2.1", dst_port=80)
    assert siem.flush()
    assert len(attempts) == 1


def test_sniffer_imports_without_soc_core():
    """End-to-end proof in a clean interpreter: the module graph the sniffer
    pulls in must not require soc_core to be importable."""
    code = (
        "import sys, types;"
        "sys.modules['scapy'] = types.ModuleType('scapy');"
        "m = types.ModuleType('scapy.all');"
        "m.AsyncSniffer = m.sniff = m.IP = m.TCP = m.UDP = m.Raw = object;"
        "sys.modules['scapy.all'] = m;"
        "import Handling.sniffer as s;"
        "from Handling import siem;"
        "assert siem.enabled() is False;"
        "print('OK')"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True, text=True,
        # The environment is inherited and then overridden, not replaced.
        # Replacing it with {"PATH": "/usr/bin:/bin", ...} pinned a POSIX
        # PATH and dropped SYSTEMROOT, so on Windows the subprocess could not
        # start Python at all. Only the variable under test needs setting.
        env={**os.environ, "IPS_SIEM_EMIT": "0"},
    )
    assert result.returncode == 0, result.stderr
    assert "OK" in result.stdout


def test_hook_receives_the_full_rule_not_just_its_name(monkeypatch):
    """The reason this hook exists. The text log carries only rule['name'];
    the pattern is what an analyst needs to judge a false positive."""
    captured = {}
    siem.reset()
    monkeypatch.setattr(siem, "_emit_fn", lambda **kw: captured.update(kw))

    rule = {"name": "SQL Injection (Union Based)", "pattern": "UNION", "ports": [80]}
    siem.emit_detection(rule=rule, src_ip="198.51.100.9", dst_port=80,
                        payload="GET /?q=1 UNION SELECT 1", blocked=True,
                        response_time_s=0.0012)
    assert siem.flush()

    assert captured["rule"]["pattern"] == "UNION"
    assert captured["payload"].startswith("GET /?q=1 UNION")
    assert captured["blocked"] is True


# --------------------------------------------------------------------------
# socket transport (Week 4)
# --------------------------------------------------------------------------

def test_socket_is_preferred_over_the_import_hook(monkeypatch):
    """The production collector is Rust, so a Python import hook cannot reach
    it. The socket must win whenever something is listening."""
    import json
    import socket as sk
    import threading

    server = sk.socket(sk.AF_INET, sk.SOCK_STREAM)
    server.setsockopt(sk.SOL_SOCKET, sk.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    received: list[dict] = []

    def serve():
        conn, _ = server.accept()
        buf = b""
        try:
            conn.settimeout(2.0)
            while len(received) < 2:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.strip():
                        received.append(json.loads(line))
        except Exception:
            pass
        finally:
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    monkeypatch.delenv("IPS_SIEM_EMIT", raising=False)
    monkeypatch.setenv("SOC_INGEST_PORT", str(port))
    siem.reset()
    try:
        assert siem.transport() == "socket"
        siem.emit_detection(
            rule={"name": "SQL Injection (Union Based)", "pattern": "union select",
                  "ports": [80]},
            src_ip="198.51.100.23", dst_port=80,
            payload="GET /s?q=1 union select 1", blocked=True, response_time_s=0.001,
        )
        assert siem.flush()
        thread.join(timeout=2)
    finally:
        siem.reset()
        server.close()

    assert received[0]["kind"] == "hello"
    assert received[0]["sensor"] == "ips"
    detection = received[1]
    assert detection["kind"] == "ips_detection"
    # The pattern and the payload -- the two things the text log drops.
    assert detection["rule"]["pattern"] == "union select"
    assert "union select" in detection["payload"]
    assert detection["blocked"] is True


def test_falls_back_when_nothing_is_listening(monkeypatch):
    """socket -> import hook -> log-only. Never an exception, never a block."""
    monkeypatch.delenv("IPS_SIEM_EMIT", raising=False)
    monkeypatch.setenv("SOC_INGEST_PORT", "1")  # nothing will be there
    siem.reset()
    assert siem.transport() in ("import", "none")
    siem.emit_detection(rule={"name": "x", "pattern": "y", "ports": [80]},
                        src_ip="1.2.3.4", dst_port=80)
    siem.reset()


def test_socket_client_does_not_import_soc_core():
    """The socket path exists to remove a Python dependency. It would be
    self-defeating for the client to need soc_core installed."""
    import inspect
    import re

    source = inspect.getsource(siem._SocketClient)
    # Look for actual imports, not the word appearing in a docstring.
    assert not re.search(r"^\s*(?:from|import)\s+soc_core", source, re.M)


def test_payload_is_bounded_before_it_reaches_the_socket(monkeypatch):
    captured: list[dict] = []
    monkeypatch.delenv("IPS_SIEM_EMIT", raising=False)
    siem.reset()

    class FakeClient:
        def connected(self):
            return True

        def send(self, message):
            captured.append(message)
            return True

        def close(self):
            pass

    monkeypatch.setattr(siem, "_client", FakeClient())
    siem.emit_detection(rule={"name": "x", "pattern": "y", "ports": [80]},
                        src_ip="1.2.3.4", dst_port=80, payload="A" * 10_000)
    assert siem.flush()
    assert len(captured[0]["payload"]) == 2048
    siem.reset()


def test_a_stalled_collector_does_not_slow_detection(monkeypatch):
    """Delivery used to run on the inspection worker, so a collector that
    stopped reading cost every detection the 0.25s send timeout."""
    import threading
    release = threading.Event()

    class StalledClient:
        def connected(self):
            return True

        def send(self, message):
            release.wait(5)
            return False

        def close(self):
            pass

    monkeypatch.delenv("IPS_SIEM_EMIT", raising=False)
    siem.reset()
    monkeypatch.setattr(siem, "_client", StalledClient())
    rule = {"name": "x", "pattern": "y", "ports": [80]}
    import time
    started = time.monotonic()
    for _ in range(siem.EMIT_QUEUE_MAXSIZE + 50):
        siem.emit_detection(rule=rule, src_ip="192.0.2.1", dst_port=80)
    elapsed = time.monotonic() - started
    release.set()
    assert elapsed < 1.0, f"emit blocked the caller for {elapsed:.2f}s"
    assert siem.dropped >= 49, "overflow is counted, not silently lost"


class Collector:
    """A collector on a port of its own that can stop, start and hang up."""

    def __init__(self, port=0):
        import socket as sk

        self.received = []
        self.connections = []
        self.server = sk.socket(sk.AF_INET, sk.SOCK_STREAM)
        if os.name != "nt":  # there it would let two servers share the port
            self.server.setsockopt(sk.SOL_SOCKET, sk.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", port))
        self.port = self.server.getsockname()[1]

    def start(self, refuse=False):
        import threading

        self.server.listen()
        threading.Thread(target=self._accept, args=(refuse,), daemon=True).start()
        return self

    def _accept(self, refuse):
        import threading

        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            self.connections.append(conn)
            if refuse:
                conn.close()
            else:
                threading.Thread(target=self._read, args=(conn,), daemon=True).start()

    def _read(self, conn):
        import json

        try:
            for line in conn.makefile("rb"):
                message = json.loads(line)
                if message["kind"] != "hello":
                    self.received.append(message["rule"]["name"])
        except OSError:
            pass

    def hang_up(self):
        import socket as sk

        for conn in self.connections:
            try:
                conn.shutdown(sk.SHUT_RDWR)
            except OSError:
                pass

    def close(self):
        import socket as sk

        self.hang_up()
        try:
            self.server.shutdown(sk.SHUT_RDWR)  # Linux: ends the waiting accept
        except OSError:
            pass
        self.server.close()


def _wait_until(condition, timeout=5.0):
    import time

    deadline = time.monotonic() + timeout
    while not condition() and time.monotonic() < deadline:
        time.sleep(0.01)
    return condition()


def _emit(name):
    siem.emit_detection(rule={"name": name, "pattern": "p", "ports": [80]},
                        src_ip="192.0.2.1", dst_port=80)
    assert siem.flush()


def _use(monkeypatch, port):
    monkeypatch.delenv("IPS_SIEM_EMIT", raising=False)
    monkeypatch.setenv("SOC_INGEST_HOST", "127.0.0.1")
    monkeypatch.setenv("SOC_INGEST_PORT", str(port))
    monkeypatch.setattr(siem, "RETRY_SECONDS", 0.05)
    _block_soc_core(monkeypatch)
    siem.reset()


def test_a_collector_that_starts_after_the_sensor_is_found(monkeypatch):
    """The first failed connection used to be the answer for the whole run."""
    collector = Collector()  # bound, not listening: connections are refused
    _use(monkeypatch, collector.port)
    try:
        _emit("before")
        collector.start()
        assert _wait_until(siem.enabled)
        _emit("after")
        assert _wait_until(lambda: collector.received == ["after"]), collector.received
    finally:
        siem.reset()
        collector.close()


def test_nothing_is_lost_when_the_collector_closes_the_connection(monkeypatch):
    """A write to a closed connection succeeds once, and was lost."""
    import select

    collector = Collector().start()
    _use(monkeypatch, collector.port)
    try:
        for i, name in enumerate(["one", "two", "three"]):
            _emit(name)
            assert _wait_until(lambda: len(collector.received) == i + 1), collector.received
            # Seen on the socket itself: asking `siem` would let it notice.
            sock = siem._client._sock
            collector.hang_up()
            assert select.select([sock], [], [], 5)[0]
        assert siem.unsent() == 0
    finally:
        siem.reset()
        collector.close()


def test_a_burst_waits_for_the_next_try(monkeypatch):
    """Dropped, it would cost everything found in the second after a close."""
    collector = Collector().start()
    _use(monkeypatch, collector.port)
    monkeypatch.setattr(siem, "RETRY_SECONDS", 0.5)
    try:
        _emit("0")
        assert _wait_until(lambda: collector.received)
        collector.hang_up()
        for i in range(1, 200):
            siem.emit_detection(rule={"name": str(i), "pattern": "p", "ports": [80]},
                                src_ip="192.0.2.1", dst_port=80)
        assert siem.flush(5)
        assert _wait_until(lambda: len(collector.received) == 200), len(collector.received)
        assert siem.unsent() == 0
    finally:
        siem.reset()
        collector.close()


def test_the_import_hook_is_not_used_once_a_collector_was_reached(monkeypatch):
    """Two stores would each have a part of the detections."""
    calls = []
    collector = Collector().start()
    _use(monkeypatch, collector.port)
    monkeypatch.setattr(siem, "_emit_fn", lambda **kw: calls.append(kw))
    try:
        _emit("one")
        assert _wait_until(lambda: collector.received == ["one"])
        collector.close()
        _emit("two")
        assert calls == []
        assert siem.undelivered == 1
    finally:
        siem.reset()
        collector.close()


@pytest.mark.parametrize("port", ["514O", "0", "99999"])
def test_a_mistyped_port_is_said_and_not_worked_around(monkeypatch, capsys, port):
    calls = []
    monkeypatch.setenv("SOC_INGEST_PORT", port)
    monkeypatch.setattr(siem, "_emit_fn", lambda **kw: calls.append(kw))
    for _ in range(3):
        _emit("x")
    assert calls == []
    assert siem.unsent() == 3
    assert capsys.readouterr().out.count("SOC_INGEST_PORT") == 1


def test_a_collector_that_stays_away_costs_one_wait_and_every_loss_is_counted(monkeypatch):
    import time

    collector = Collector().start()
    _use(monkeypatch, collector.port)
    monkeypatch.setattr(siem, "RETRY_SECONDS", 0.5)
    try:
        _emit("0")
        assert _wait_until(lambda: collector.received)
        collector.close()
        started = time.monotonic()
        for i in range(20):
            siem.emit_detection(rule={"name": str(i), "pattern": "p", "ports": [80]},
                                src_ip="192.0.2.1", dst_port=80)
        assert siem.flush(8)
        assert time.monotonic() - started < 4  # 20 waits would be 10 s
        assert siem.unsent() == 20
        siem.dropped += 1  # a full queue counts too
        assert siem.unsent() == 21
    finally:
        siem.reset()
        collector.close()


def test_a_slow_connect_does_not_make_the_next_wait_longer(monkeypatch):
    import time

    monkeypatch.setattr(siem, "RETRY_SECONDS", 0.1)
    monkeypatch.setattr(siem._SocketClient, "connect",
                        lambda self: time.sleep(0.2) or True)
    assert siem._resolve() is siem._client is not None
    assert siem._next_try - time.monotonic() < 0.5  # not 10 times 0.2 s


@pytest.mark.parametrize("fails, lost", [(1, 0), (2, 1)])
def test_a_failed_write_is_tried_once_more(monkeypatch, fails, lost):
    results = [False] * fails + [True]

    class Client:
        def connected(self):
            return True

        def send(self, message):
            return results.pop(0)

        def close(self):
            pass

    monkeypatch.setattr(siem, "_client", Client())
    _emit("x")
    assert siem.unsent() == lost


def test_a_closed_stdout_does_not_reach_the_sensor(monkeypatch):
    def broken(*args, **kwargs):
        raise BrokenPipeError

    monkeypatch.setenv("SOC_INGEST_PORT", "none")
    monkeypatch.setattr("builtins.print", broken)
    _emit("x")
    assert siem.unsent() == 1


def test_a_collector_that_refuses_is_counted_and_said_once(monkeypatch, capsys):
    collector = Collector().start(refuse=True)
    _use(monkeypatch, collector.port)
    monkeypatch.setattr(siem, "RETRY_SECONDS", 60)
    monkeypatch.setattr(siem, "SETTLE_SECONDS", 5)
    try:
        for i in range(20):
            _emit(str(i))
        assert siem.undelivered == 20
        assert len(collector.connections) == 1, "not one connection per detection"
        assert capsys.readouterr().out.count("[siem]") == 1
    finally:
        siem.reset()
        collector.close()


def test_the_inspection_worker_never_connects(monkeypatch):
    import threading

    callers = []
    monkeypatch.delenv("IPS_SIEM_EMIT", raising=False)
    monkeypatch.setattr(siem, "_resolve",
                        lambda: callers.append(threading.current_thread().name))
    _emit("x")
    assert callers == ["ips-siem-emit"]

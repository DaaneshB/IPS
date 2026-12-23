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
def _clean_hook():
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
    monkeypatch.setattr(siem, "_checked", True)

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
    monkeypatch.setattr(siem, "_checked", True)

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
        def send(self, message):
            captured.append(message)
            return True

        def close(self):
            pass

    monkeypatch.setattr(siem, "_client", FakeClient())
    monkeypatch.setattr(siem, "_checked", True)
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
        def send(self, message):
            release.wait(5)
            return False

        def close(self):
            pass

    monkeypatch.delenv("IPS_SIEM_EMIT", raising=False)
    siem.reset()
    monkeypatch.setattr(siem, "_client", StalledClient())
    monkeypatch.setattr(siem, "_checked", True)
    rule = {"name": "x", "pattern": "y", "ports": [80]}
    import time
    started = time.monotonic()
    for _ in range(siem.EMIT_QUEUE_MAXSIZE + 50):
        siem.emit_detection(rule=rule, src_ip="192.0.2.1", dst_port=80)
    elapsed = time.monotonic() - started
    release.set()
    assert elapsed < 1.0, f"emit blocked the caller for {elapsed:.2f}s"
    assert siem.dropped >= 49, "overflow is counted, not silently lost"

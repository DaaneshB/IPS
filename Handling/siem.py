"""Optional SIEM emit hook.

The IPS already writes ips_events.log, and soc-platform can ingest that file
from the outside with no changes here at all. This module exists for the
lossless path: the log line records only the rule *name*, so the pattern that
matched, the payload, and the port list never reach the SIEM. An analyst
triaging a false positive needs all three. Week 3 measured the cost of that
loss: 0 of 101 findings were backtestable.

Two transports, tried in order:

  1. **Socket** -- line-delimited JSON to the collector on 127.0.0.1:5140.
     Preferred, because it works whatever the collector is written in. The
     production collector (`socd`) is Rust, so a Python import hook would
     not reach it at all.
  2. **Python import hook** -- `soc_core.emit`, kept as a fallback for a
     Python-only setup with no collector running.

Then log-only, which is the original behaviour.

Nothing here uses a third-party library: the socket client is stdlib, so the
IPS gains no dependency from choosing the socket path.

Hard rule: the IPS must run identically when soc_core is not installed. Import
failure, a missing store, a locked database -- none of them may affect packet
inspection or firewall response. Everything below is wrapped accordingly, and
tests/test_siem_hook.py proves it.

Disable explicitly with IPS_SIEM_EMIT=0.
"""
from __future__ import annotations

import os
import queue
import threading
import time
from typing import Any, Optional

_emit_fn = None
_client = None
_checked = False
_warned = False

#: Hand-off between the inspection workers and the one thread that talks to
#: the SIEM. Delivery used to run on the inspection worker itself: a collector
#: that accepted and then stopped reading cost each detection the 0.25s send
#: timeout (0.5s with the reconnect), so two workers managed 4-8 detections a
#: second, the packet queue filled and capture dropped packets. Two workers
#: also shared `_client` with no lock, so their writes could interleave inside
#: one NDJSON line. Now workers only enqueue, and only the emitter thread
#: touches `_client` or `_emit_fn`.
EMIT_QUEUE_MAXSIZE = 1000
_queue: "queue.Queue[Optional[dict]]" = queue.Queue(maxsize=EMIT_QUEUE_MAXSIZE)
_emitter: Optional[threading.Thread] = None
_emitter_lock = threading.Lock()
#: Detections dropped because the emit queue was full. The SIEM missed them;
#: the text log did not.
dropped = 0
_drop_warned = False

def _endpoint() -> tuple[str, int]:
    """Collector address, read at resolve time rather than import time.

    Reading it at import froze the value before anything could configure it --
    including the operator, not just the tests.
    """
    return (
        os.environ.get("SOC_INGEST_HOST", "127.0.0.1"),
        int(os.environ.get("SOC_INGEST_PORT", "5140")),
    )


def _resolve():
    """Resolve a transport once, lazily.

    Lazily so that importing this module never drags in the SIEM's import
    chain or opens a socket. Once, because a failed lookup must not be retried
    on every packet.
    """
    global _emit_fn, _client, _checked
    if _checked:
        return _emit_fn or _client
    _checked = True

    if os.environ.get("IPS_SIEM_EMIT", "1") == "0":
        return None

    # 1. Socket. Stdlib only, and transport-agnostic about the collector's
    #    implementation language.
    try:
        _client = _SocketClient(*_endpoint())
        if _client.connect():
            return _client
        _client = None
    except Exception:  # noqa: BLE001
        _client = None

    # 2. Python import hook, for a Python-only setup with no collector.
    try:
        from soc_core.emit import emit_ips_detection

        _emit_fn = emit_ips_detection
    except ImportError:
        _emit_fn = None
    return _emit_fn


class _SocketClient:
    """Minimal NDJSON client. Deliberately not importing soc_core.

    Duplicating ~30 lines of socket code is the right call here: taking the
    client from soc_core would make the socket path -- the one that exists to
    remove a Python dependency -- depend on Python soc_core being installed.
    """

    def __init__(self, host: str, port: int, timeout: float = 0.25) -> None:
        self.host, self.port, self.timeout = host, port, timeout
        self._sock = None

    def connect(self) -> bool:
        import json
        import socket

        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.sendall(
                json.dumps({"kind": "hello", "protocol": 1, "sensor": "ips"}).encode()
                + b"\n"
            )
            self._sock = sock
            return True
        except OSError:
            self._sock = None
            return False

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def send(self, message: dict) -> bool:
        import json

        line = json.dumps(message, separators=(",", ":")).encode() + b"\n"
        for attempt in (1, 2):
            if self._sock is None and not self.connect():
                return False
            try:
                self._sock.sendall(line)
                return True
            except OSError:
                self.close()
                if attempt == 2:
                    return False
        return False


def _emit_loop(q: "queue.Queue[Optional[dict]]") -> None:
    while True:
        item = q.get()
        try:
            if item is None:
                return
            _deliver(**item)
        finally:
            q.task_done()


def _ensure_emitter() -> None:
    global _emitter
    with _emitter_lock:
        if _emitter is None or not _emitter.is_alive():
            _emitter = threading.Thread(target=_emit_loop, args=(_queue,),
                                        name="ips-siem-emit", daemon=True)
            _emitter.start()


def flush(timeout: float = 2.0) -> bool:
    """Wait until everything queued so far is delivered (or given up on).

    For tests and shutdown. Returns False if the timeout passed first.
    """
    deadline = time.monotonic() + timeout
    while _queue.unfinished_tasks:
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.005)
    return True


def reset() -> None:
    """Clear the cached lookup. For tests that toggle the environment."""
    global _emit_fn, _client, _checked, _warned, _emitter, _queue, dropped, _drop_warned
    with _emitter_lock:
        if _emitter is not None and _emitter.is_alive():
            try:
                _queue.put(None, timeout=1)
            except queue.Full:
                pass
            _emitter.join(timeout=2)
        _emitter = None
        _queue = queue.Queue(maxsize=EMIT_QUEUE_MAXSIZE)
    if _client is not None:
        _client.close()
    _emit_fn, _client, _checked, _warned = None, None, False, False
    dropped, _drop_warned = 0, False


def enabled() -> bool:
    return _resolve() is not None


def transport() -> str:
    """Which path is in use: 'socket', 'import', or 'none'."""
    _resolve()
    if _client is not None:
        return "socket"
    if _emit_fn is not None:
        return "import"
    return "none"


def emit_detection(
    *,
    rule: dict[str, Any],
    src_ip: Optional[str],
    dst_port: Optional[int],
    payload: Optional[str] = None,
    blocked: bool = False,
    response_time_s: Optional[float] = None,
    also: Optional[list] = None,
) -> None:
    """Best-effort structured emit. Never raises, never blocks detection.

    Enqueues and returns; delivery happens on the emitter thread. A full
    queue drops the detection for the SIEM (counted in `dropped`, warned
    once) rather than stalling inspection.
    """
    global dropped, _drop_warned
    try:
        if _resolve() is None:
            return
        _ensure_emitter()
        _queue.put_nowait({
            "rule": rule, "src_ip": src_ip, "dst_port": dst_port,
            "payload": payload, "blocked": blocked,
            "response_time_s": response_time_s,
            "also": list(also or []),
        })
    except queue.Full:
        dropped += 1
        if not _drop_warned:
            _drop_warned = True
            print(f"[siem] emit queue full ({EMIT_QUEUE_MAXSIZE}); dropping "
                  f"structured detections until the collector catches up. "
                  f"ips_events.log still has them.")
    except Exception:  # noqa: BLE001 - the SIEM must never break the sensor
        pass


def _deliver(
    *,
    rule: dict[str, Any],
    src_ip: Optional[str],
    dst_port: Optional[int],
    payload: Optional[str] = None,
    blocked: bool = False,
    response_time_s: Optional[float] = None,
    also: Optional[list] = None,
) -> None:
    """Send one detection. Runs on the emitter thread only."""
    try:
        if _client is not None:
            message = {
                "kind": "ips_detection",
                "rule": {
                    "name": rule.get("name"),
                    "pattern": rule.get("pattern"),
                    "ports": list(rule.get("ports", [])),
                },
                "src_ip": src_ip,
                "dst_port": dst_port,
                "blocked": bool(blocked),
            }
            if payload is not None:
                # Bounded before it reaches the socket: the payload is
                # attacker-controlled, so an unbounded one must never be
                # written at all.
                message["payload"] = payload[:2048]
            if response_time_s is not None:
                message["response_time_s"] = response_time_s
            if also:
                # The other rules that matched the same packet. Additive: a
                # receiver that predates it reads `rule` and ignores this.
                message["also_matched"] = [r.get("name") for r in also]
            _client.send(message)
            return

        kwargs = dict(rule=rule, src_ip=src_ip, dst_port=dst_port, payload=payload,
                      blocked=blocked, response_time_s=response_time_s)
        if also:
            try:
                _emit_fn(**kwargs, also_matched=[r.get("name") for r in also])
                return
            except TypeError:
                # An installed soc_core older than the also_matched field:
                # send the primary rule only rather than lose the detection.
                pass
        _emit_fn(**kwargs)
    except Exception as exc:  # noqa: BLE001
        # A SIEM that is down must degrade the SIEM, not the sensor. Warn once
        # so the failure is visible, then stay silent rather than printing a
        # line per packet and turning a storage problem into a log flood.
        global _warned
        if not _warned:
            _warned = True
            print(f"[siem] structured emit disabled after error: {exc}")

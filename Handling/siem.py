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

Then log-only, which is the original behaviour. The socket is tried again, at
most once per RETRY_SECONDS, so a collector may start after the sensor. When a
connection ends, the detection at hand waits for that next try and the others
wait in the queue; if it fails they are dropped and counted.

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

#: Shortest gap between two attempts to connect to the collector.
RETRY_SECONDS = 1.0

#: How long a new connection is watched for an immediate close. The wait ends
#: as soon as the close arrives; an accepted connection waits all of it, once.
SETTLE_SECONDS = 0.05

_emit_fn = None
_client = None
_import_tried = False
_next_try = 0.0
_warned = False
#: Set when a connection has ended and no new one was tried yet.
_hung_up = False
#: Set once a collector has accepted a connection, or was asked for with a
#: port that is none. From then on the import hook is not used, and what does
#: not go out is counted.
_expect_socket = False

#: Hand-off between the inspection workers and the one thread that talks to
#: the SIEM. Delivery used to run on the inspection worker itself: a collector
#: that accepted and then stopped reading cost each detection the 0.25s send
#: timeout (0.5s with the reconnect), so two workers managed 4-8 detections a
#: second, the packet queue filled and capture dropped packets. Two workers
#: also shared `_client` with no lock, so their writes could interleave inside
#: one NDJSON line. Now workers only enqueue, and only the emitter thread
#: touches `_client` or `_emit_fn` (`enabled` and `transport` do too, and are
#: for tests).
EMIT_QUEUE_MAXSIZE = 1000
_queue: "queue.Queue[Optional[dict]]" = queue.Queue(maxsize=EMIT_QUEUE_MAXSIZE)
_emitter: Optional[threading.Thread] = None
_emitter_lock = threading.Lock()
#: Detections dropped because the emit queue was full. The SIEM missed them;
#: the text log did not.
dropped = 0
_drop_warned = False
#: Detections not sent because the collector was gone. Same consequence.
undelivered = 0


def _endpoint() -> tuple[str, int]:
    """Collector address, read at resolve time rather than import time.

    Reading it at import froze the value before anything could configure it --
    including the operator, not just the tests. Raises ValueError when
    SOC_INGEST_PORT is not a port number.
    """
    port = int(os.environ.get("SOC_INGEST_PORT", "5140"))
    if not 0 < port < 65536:
        raise ValueError(f"port out of range: {port}")
    return os.environ.get("SOC_INGEST_HOST", "127.0.0.1"), port


def disabled() -> bool:
    return os.environ.get("IPS_SIEM_EMIT", "1") == "0"


def _resolve():
    """The transport to use for the next detection, or None.

    Connects, so the inspection workers must not call it. A failed connection
    is not remembered as the answer: that used to leave a sensor started
    before its collector silent for the whole run. The soc_core import is
    tried once only.
    """
    global _emit_fn, _client, _import_tried, _next_try, _expect_socket, _hung_up
    if disabled():
        return None
    if _client is not None:
        if _client.connected():
            return _client
        _client, _hung_up = None, True

    # 1. Socket. Stdlib only, and transport-agnostic about the collector's
    #    implementation language.
    now = time.monotonic()
    if _hung_up and now < _next_try:
        # At most RETRY_SECONDS, once per connection. Not longer: a detection
        # carries no time of its own, and the collector dates it on arrival.
        time.sleep(_next_try - now)
        now = _next_try
    if now >= _next_try:
        _hung_up = False
        try:
            client = _SocketClient(*_endpoint())
        except ValueError as exc:
            # Somebody asked for a collector and mistyped it. Writing the
            # detections somewhere else instead would hide that.
            _expect_socket = True
            _warn_once(f"SOC_INGEST_PORT is not a port number: {exc}")
            return None
        if client.connect():
            _client = client
        _expect_socket = _expect_socket or client.accepted
        # After a success too: a collector that keeps closing on us must not
        # cost a reconnect per detection.
        done = time.monotonic()
        _next_try = done + RETRY_SECONDS
        if _client is not None:
            return _client
        # A name that takes long to look up must not take most of this
        # thread's time.
        _next_try = max(_next_try, done + 10 * (done - now))

    # 2. Python import hook, for a Python-only setup with no collector.
    if _expect_socket:
        return None
    if _emit_fn is None and not _import_tried:
        _import_tried = True
        try:
            from soc_core.emit import emit_ips_detection

            _emit_fn = emit_ips_detection
        except Exception:  # noqa: BLE001 - absent or broken, the IPS runs without it
            pass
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
        self.accepted = False

    def connect(self) -> bool:
        import json
        import select
        import socket

        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            self.accepted = True
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.sendall(
                json.dumps({"kind": "hello", "protocol": 1, "sensor": "ips"}).encode()
                + b"\n"
            )
            self._sock = sock
            # A collector with no free slot accepts and then closes. Give that
            # a moment to arrive, or the next write counts as a delivery.
            select.select([sock], [], [], SETTLE_SECONDS)
            return self.connected()
        except (OSError, ValueError):  # ValueError: a host name that cannot exist
            self._sock = None
            return False

    def connected(self) -> bool:
        """Whether the collector still holds its end open.

        A write to a connection the other side has closed succeeds once and
        the detection is gone, so look for the close before writing. That
        leaves a gap: what is written before the close arrives is lost. Only
        an answer from the collector could tell, and it sends none. Anything it does send is discarded.
        """
        import select

        if self._sock is None:
            return False
        try:
            for _ in range(16):
                if not select.select([self._sock], [], [], 0)[0]:
                    break
                if not self._sock.recv(4096):
                    self.close()
                    break
        except (OSError, ValueError):
            self.close()
        return self._sock is not None

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def send(self, message: dict) -> bool:
        import json

        line = json.dumps(message, separators=(",", ":")).encode() + b"\n"
        if self._sock is None:
            return False
        try:
            self._sock.sendall(line)
            return True
        except OSError:
            self.close()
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


def unsent() -> int:
    """Detections not sent, or still waiting. Asked at shutdown, after `flush`.

    Where there is neither a collector nor soc_core, nothing is counted: that
    is a sensor without a SIEM, not a loss.
    """
    return dropped + undelivered + _queue.unfinished_tasks


def reset() -> None:
    """Clear the cached lookup. For tests that toggle the environment."""
    global _emit_fn, _client, _import_tried, _next_try, _warned, _expect_socket, _hung_up
    global _emitter, _queue, dropped, _drop_warned, undelivered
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
    _emit_fn, _client = None, None
    _import_tried, _next_try, _warned = False, 0.0, False
    _expect_socket, _hung_up = False, False
    dropped, _drop_warned, undelivered = 0, False, 0


def enabled() -> bool:
    return _resolve() is not None


def transport() -> str:
    """Which path is in use: 'socket', 'import', or 'none'."""
    active = _resolve()
    if active is None:
        return "none"
    return "socket" if active is _client else "import"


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
        if disabled():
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
            _say(f"emit queue full ({EMIT_QUEUE_MAXSIZE}); dropping "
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
    global undelivered
    try:
        active = _resolve()
        if active is None:
            if _expect_socket:
                undelivered += 1
                _warn_once("the collector is gone; detections are not sent until it "
                           "is back. ips_events.log still has them.")
            return
        if active is _client:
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
            if active.send(message):
                return
            active = _resolve()  # it closed while we wrote: one more try
            if active is None or active is not _client or not active.send(message):
                undelivered += 1
            return

        kwargs = dict(rule=rule, src_ip=src_ip, dst_port=dst_port, payload=payload,
                      blocked=blocked, response_time_s=response_time_s)
        if also:
            try:
                active(**kwargs, also_matched=[r.get("name") for r in also])
                return
            except TypeError:
                # An installed soc_core older than the also_matched field:
                # send the primary rule only rather than lose the detection.
                pass
        active(**kwargs)
    except Exception as exc:  # noqa: BLE001
        # A SIEM that is down must degrade the SIEM, not the sensor. Warn once
        # so the failure is visible, then stay silent rather than printing a
        # line per packet and turning a storage problem into a log flood.
        undelivered += 1
        _warn_once(f"structured emit failed: {exc}")


def _say(text: str) -> None:
    try:
        print(f"[siem] {text}")
    except Exception:  # noqa: BLE001 - stdout is gone; the sensor goes on
        pass


def _warn_once(why: str) -> None:
    global _warned
    if not _warned:
        _warned = True
        _say(why)

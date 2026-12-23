"""Find out why a capture sees nothing, in one command.

Run this instead of guessing. It generates its own loopback traffic, so it
needs no second window and no running target, and it answers the four
questions that between them explain every zero-packet run:

  1. Which interface does the IPS resolve, and can it be opened at all?
  2. Does the capture filter compile for this link type?
  3. Does an UNFILTERED capture see loopback traffic?
  4. Does a FILTERED capture see the same traffic?

3 vs 4 is the decisive comparison. If unfiltered works and filtered does
not, the filter is excluding everything -- the driver's filter engine and
the link type disagree with what libpcap compiled. If neither works, the
traffic never reaches this interface, which on Windows usually means it is
published by a VM or container that does not route via host loopback.

Usage:
    python tools/diagnose_capture.py            # loopback, self-generated traffic
    python tools/diagnose_capture.py --port 3000  # probe a port you are serving
"""

from __future__ import annotations

import argparse
import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CAPTURE_SECONDS = 6.0
PROBES = 4


def _say(label: str, value: object) -> None:
    print(f"  {label:<26} {value}")


def _generate(port: int, delay: float = 1.5) -> None:
    """Make real loopback traffic.

    A refused connection still puts a SYN and an RST on the wire, so this
    works whether or not anything is listening -- which matters, because
    "nothing was listening" must not be confusable with "capture is broken".
    """
    time.sleep(delay)
    for _ in range(PROBES):
        try:
            conn = socket.create_connection(("127.0.0.1", port), timeout=1)
            conn.sendall(
                b"GET /?q=' OR 1=1-- HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            conn.close()
        except OSError:
            pass  # refused is fine; the packets still happened
        time.sleep(0.4)


def _capture(iface, bpf, port: int) -> tuple[int, int, str | None]:
    """Return (total packets, packets on `port`, error)."""
    from scapy.all import AsyncSniffer
    from scapy.layers.inet import TCP

    seen: list = []
    try:
        sniffer = AsyncSniffer(iface=iface, filter=bpf, store=True,
                               prn=seen.append)
        sniffer.start()
    except Exception as exc:
        return 0, 0, f"{type(exc).__name__}: {exc}"

    threading.Thread(target=_generate, args=(port,), daemon=True).start()
    deadline = time.monotonic() + CAPTURE_SECONDS
    while time.monotonic() < deadline:
        time.sleep(0.2)
        # The whole point of this script: the error lives here, not in a
        # raised exception. scapy sets running=True before opening the
        # socket, so a dead capture looks healthy unless you read this.
        if getattr(sniffer, "exception", None) is not None:
            exc = sniffer.exception
            return 0, 0, f"{type(exc).__name__}: {exc}"
    try:
        sniffer.stop()
    except Exception as exc:
        return 0, 0, f"{type(exc).__name__}: {exc}"

    on_port = sum(1 for p in seen
                  if TCP in p and port in (p[TCP].sport, p[TCP].dport))
    return len(seen), on_port, None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=3000,
                        help="port to probe (default 3000)")
    args = parser.parse_args(argv)

    import Configurations.config as config

    print("\nIPS capture diagnosis")
    print("=" * 62)

    print("\n1. Interface")
    _say("IPS_INTERFACE env", os.environ.get("IPS_INTERFACE") or "(unset)")
    _say("resolved", repr(config.INTERFACE))
    _say("capturable loopback", config.is_capturable_loopback(config.INTERFACE))
    try:
        from scapy.all import conf
        _say("scapy conf.loopback_name", repr(conf.loopback_name))
    except Exception as exc:
        _say("scapy conf.loopback_name", f"unavailable: {exc}")

    print("\n2. Filter")
    _say("expression", config.BPF_FILTER or "(none)")
    try:
        from scapy.arch.common import compile_filter
        program = compile_filter(config.BPF_FILTER)
    except ImportError as exc:
        # Not the filter's fault: there is no libpcap/Npcap to compile it.
        # The capture below fails for the same reason and gives the verdict.
        program = None
        _say("compiles", f"not checked -- {exc}")
    except Exception as exc:
        _say("compiles", f"NO -- {type(exc).__name__}: {exc}")
        print("\n  The filter does not compile. Nothing below will work. "
              "Check IPS_EXTRA_PORTS.")
        return 2
    # bf_len, not len(bf_insns): the latter is a ctypes pointer with no
    # length, and reading it raises -- which an outer try/except would have
    # reported as "the filter does not compile", sending the reader after a
    # filter bug that does not exist. Counted outside the compile guard so
    # a formatting mistake here can never be mistaken for a rejection.
    if program is not None:
        try:
            _say("compiles", f"yes ({program.bf_len} instructions)")
        except Exception:
            _say("compiles", "yes")

    print(f"\n3. Unfiltered capture on {config.INTERFACE!r} "
          f"({CAPTURE_SECONDS:.0f}s, self-generated traffic to port {args.port})")
    bare_total, bare_port, bare_err = _capture(config.INTERFACE, None, args.port)
    if bare_err:
        _say("ERROR", bare_err)
    else:
        _say("packets", bare_total)
        _say(f"on port {args.port}", bare_port)

    print(f"\n4. Filtered capture (the IPS's own filter)")
    filt_total, filt_port, filt_err = _capture(
        config.INTERFACE, config.BPF_FILTER or None, args.port)
    if filt_err:
        _say("ERROR", filt_err)
    else:
        _say("packets", filt_total)
        _say(f"on port {args.port}", filt_port)

    print("\n" + "=" * 62)
    print("VERDICT\n")

    if bare_err or filt_err:
        print("  The capture could not start. The error above is the answer --")
        print("  it is the one the IPS used to discard.")
        return 2
    if bare_total == 0:
        print("  Nothing was captured even unfiltered. Either this interface")
        print("  carries no traffic, or capture is not permitted here.")
        print("  On Windows: check the shell is elevated.")
        return 1
    if bare_port == 0:
        print(f"  Loopback capture works ({bare_total} packets) but NOTHING on")
        print(f"  port {args.port}. The traffic is not crossing this interface.")
        print("  If the service on that port runs in Docker or a VM, its")
        print("  published port may not traverse host loopback at all.")
        print("  Control: serve the port natively and re-run --")
        print(f"    python -m http.server {args.port} --bind 127.0.0.1")
        return 1
    if filt_port == 0:
        print(f"  Unfiltered saw {bare_port} packets on port {args.port};")
        print("  filtered saw none. THE FILTER IS EXCLUDING EVERYTHING.")
        print("  It compiles, so the driver's filter engine and this link")
        print("  type disagree with what libpcap produced.")
        return 1

    print(f"  Capture works: {filt_port} packets on port {args.port} through")
    print("  the IPS's own filter. If the IPS still reports nothing, the")
    print("  fault is downstream of capture, not in it.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

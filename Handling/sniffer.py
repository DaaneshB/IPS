from __future__ import annotations

import os
import queue
import sys
import threading
import time
from typing import Any, Optional

import Configurations.config as config
from Handling.matcher import AHOCORASICK_AVAILABLE, PatternMatcher
from Handling.metrics import PerformanceMetrics, ThresholdTracker
from Handling.post_detection import log_event, block_ip
from Handling import siem
from scapy.all import AsyncSniffer, IP, TCP, UDP, Raw

try:  # A stub scapy (tests, the no-soc_core import check) may lack it.
    from scapy.all import IPv6
except ImportError:  # pragma: no cover
    IPv6 = None

if not AHOCORASICK_AVAILABLE:
    print("Warning: pyahocorasick not installed. Falling back to naive pattern matching.")
    print("Install with: pip install pyahocorasick")


metrics = PerformanceMetrics()
threshold_tracker = ThresholdTracker()
pattern_matcher = PatternMatcher(
    config.RULES,
    on_error=lambda msg: log_event(msg, event_type="ERROR"),
    decode=config.DECODE_PAYLOADS,
)

# Worker queue for multi-threaded packet inspection
_packet_queue: queue.Queue[Optional[tuple[str, str, int, bool]]] = queue.Queue(maxsize=config.QUEUE_MAXSIZE)
_NUM_WORKERS = config.NUM_WORKERS


def check_packet(payload: str, dst_port: int) -> tuple[Optional[dict], float]:
    return pattern_matcher.find_matches(payload, dst_port)


def check_packet_all(payload: str, dst_port: int) -> tuple[list[dict], float]:
    return pattern_matcher.find_all_matches(payload, dst_port)


def _may_block(rules: list[dict]) -> bool:
    """A rule compiled with `"action": "alert"` (an experimental Sigma rule,
    or one set alert-only) never blocks. A rules.json from before the field
    existed has no action key and keeps its old behaviour: block."""
    return any(rule.get("action", "block") == "block" for rule in rules)


def _process_packet(payload: str, src_ip: str, dst_port: int,
                    blockable: bool = True,
                    src_port: Optional[int] = None) -> None:
    """Inspect a single decoded packet and trigger response if matched.

    `blockable` is False for traffic whose source address proves nothing
    (see `_source_is_proven`). Such a match is still logged and emitted; it
    just never reaches the firewall or the block threshold.

    Every matching rule is reported, but a packet is one event: one ALERT
    line, one SIEM detection, one tick of the block threshold. Counting a
    packet once per rule would let a payload that trips three rules cross
    the threshold three times faster than one that trips a single rule.
    """
    matched, detection_time = check_packet_all(payload, dst_port)
    metrics.record_packet(detection_time)

    if not matched:
        return

    primary = matched[0]
    also = ""
    if len(matched) > 1:
        # In the message, not a new " | KEY:" field: the SIEM's log mapper
        # parses known trailing fields and would stop at an unknown one.
        also = " (also: " + "; ".join(r["name"] for r in matched[1:]) + ")"
    log_event(
        f"Detected {primary['name']}{also} from {src_ip}:{dst_port} in {detection_time*1000:.2f}ms",
        event_type="ALERT",
        src_ip=src_ip,
        attack_type=primary["name"],
        port=dst_port,
        response_time=detection_time,
    )

    if config.is_allowed(src_ip):
        # Allow-listed: still emit, as observed. Suppressing it entirely
        # would make an allow-list entry indistinguishable from a
        # detection gap when reviewing SIEM coverage.
        siem.emit_detection(
            rule=primary, src_ip=src_ip, dst_port=dst_port,
            payload=payload, blocked=False, response_time_s=detection_time,
            also=matched[1:],
        )
        return

    # Evaluated once and reused: should_block() advances the sliding
    # window, so calling it a second time for the SIEM would double-count
    # the hit and trip the threshold early. Alert-only rules do not feed
    # the threshold at all.
    will_block = (config.MODE == "block" and blockable and _may_block(matched)
                  and threshold_tracker.should_block(src_ip))

    if will_block:
        block_ip(src_ip, attack_type=primary["name"], port=dst_port,
                 response_time=detection_time, src_port=src_port)

    # Carries the block *decision*, not the firewall result -- block_ip()
    # is asynchronous and the outcome isn't known yet. A failed block still
    # surfaces: post_detection logs it as ERROR, which soc_core.mappers.ops
    # turns into a block_failure on the sensor-health panel.
    siem.emit_detection(
        rule=primary, src_ip=src_ip, dst_port=dst_port,
        payload=payload, blocked=will_block, response_time_s=detection_time,
        also=matched[1:],
    )


def _worker() -> None:
    """Consumer thread: pulls decoded packets off the queue and inspects them."""
    while True:
        item = _packet_queue.get()
        if item is None:
            break
        try:
            _process_packet(*item)
        except Exception as e:
            log_event(f"Worker error: {e}", event_type="ERROR")
        finally:
            _packet_queue.task_done()


def _source_is_proven(packet: Any) -> bool:
    """Whether the packet's source address can be trusted enough to block.

    Matching is per packet with no connection state, so a single forged
    packet used to be enough: five bare SYNs carrying `union select` with a
    spoofed source got that address firewalled -- an attacker could have the
    operator's own IP, or the provider's resolver, blocked. A TCP segment
    with ACK set and SYN clear belongs to a connection whose handshake
    completed, which an off-path spoofer cannot do. UDP has no handshake, so
    a UDP source is never proof.

    An ACK flag is evidence, not proof -- a spoofer can set it on a packet
    the kernel will then reset. The proof is in post_detection: on Linux the
    blocker asks conntrack for a flow past the handshake before installing
    anything (IPS_CONNTRACK_CHECK).
    """
    if not packet.haslayer(TCP):
        return False
    flags = int(packet[TCP].flags)
    return bool(flags & 0x10) and not flags & 0x02


def extract_packet(packet: Any) -> Optional[tuple[str, str, int, bool, int]]:
    """The fields the sensor inspects, or None for a packet it skips.

    Returns `(payload, src_ip, dst_port, blockable, src_port)`, the tuple the
    workers
    consume. Split out of `packet_callback` so the offline evaluator
    (`tools/ips_eval.py`) replays pcaps through this exact extraction rather
    than a copy of it.
    """
    if packet.haslayer(IP):
        src_ip: str = packet[IP].src
    elif IPv6 is not None and packet.haslayer(IPv6):
        # Before this, IPv6 traffic was captured (libpcap's `tcp` matches
        # both families) and then skipped without a word. Blocks go
        # through ip6tables / the inet6 ipset (post_detection).
        src_ip = packet[IPv6].src
    else:
        return None

    if packet.haslayer(TCP):
        dst_port = packet[TCP].dport
        src_port = packet[TCP].sport
    elif packet.haslayer(UDP):
        dst_port = packet[UDP].dport
        src_port = packet[UDP].sport
    else:
        return None

    if not packet.haslayer(Raw):
        return None
    payload = packet[Raw].load.decode("utf-8", errors="ignore")
    return payload, src_ip, dst_port, _source_is_proven(packet), src_port


def packet_callback(packet: Any) -> None:
    """Scapy callback: extract fields and enqueue for worker threads."""
    try:
        try:
            item = extract_packet(packet)
        except Exception as e:
            metrics.record_packet()
            log_event(f"Error decoding payload: {e}", event_type="ERROR")
            return
        if item is None:
            metrics.record_packet()
            return
        try:
            _packet_queue.put_nowait(item)
        except queue.Full:
            metrics.record_packet()
            _note_drop()

    except Exception as e:
        log_event(f"Packet processing error: {e}", event_type="ERROR")


#: Dropped-packet accounting.
#:
#: The warning used to be emitted per dropped packet. At the rate this sensor
#: advertises, an overloaded queue produced a log line per packet -- each one
#: taking a lock, printing, and appending to a file -- so the diagnostic for
#: the overload made the overload worse.
#:
#: Now counted and reported at most once per interval, with the count, which
#: is the more useful number anyway: "dropped 4,812 packets in the last 5s"
#: says something "dropping packet" repeated 4,812 times does not.
_DROP_INTERVAL_SECONDS = 5.0
_drops_since_report = 0
_drops_total = 0
_last_drop_report = 0.0
_drop_lock = threading.Lock()


def _note_drop() -> None:
    global _drops_since_report, _drops_total, _last_drop_report
    now = time.monotonic()
    with _drop_lock:
        _drops_since_report += 1
        _drops_total += 1
        if now - _last_drop_report < _DROP_INTERVAL_SECONDS:
            return
        count, total = _drops_since_report, _drops_total
        _drops_since_report = 0
        _last_drop_report = now
    log_event(
        f"Packet queue full -- dropped {count} packet(s) in the last "
        f"{_DROP_INTERVAL_SECONDS:.0f}s ({total} total); the sensor is "
        f"inspecting less traffic than is arriving",
        event_type="WARNING",
    )


def dropped_packets() -> int:
    """Total packets shed because the inspection queue was full."""
    with _drop_lock:
        return _drops_total


def _print_startup_banner() -> None:
    print("\n" + "=" * 60)
    print("SIGNATURE-BASED INTRUSION PREVENTION SYSTEM (IPS)")
    print("=" * 60)

    algo_type = "Aho-Corasick" if pattern_matcher.use_ahocorasick else "Naive String Matching"
    log_event(f"Pattern matcher initialized using {algo_type} algorithm", event_type="INFO")
    scope = "loopback" if config.is_loopback_interface(config.INTERFACE) else "LIVE TRAFFIC"
    log_event(f"IPS started on interface {config.INTERFACE} ({scope})",
              event_type="INFO")
    if config.MODE == "block":
        log_event("Response: BLOCK -- detections install firewall rules. "
                  "Undo with: python tools/unblock.py --all",
                  event_type="INFO")
    else:
        log_event("Response: ALERT only -- detections are logged, no firewall "
                  "rules are installed", event_type="INFO")
    log_event(f"Loaded {len(config.RULES)} attack signatures", event_type="INFO")
    log_event(
        f"Mode: {config.MODE} | Threshold: {config.THRESHOLD_COUNT} hits in {config.THRESHOLD_WINDOW_SECONDS}s | Workers: {_NUM_WORKERS}",
        event_type="INFO",
    )
    if config.ALLOWED_IPS:
        log_event(f"Allowlisted IPs: {', '.join(sorted(config.ALLOWED_IPS))}", event_type="INFO")
    print(f"\nMonitoring ports: {_describe_ports(config.MONITORED_PORTS)}")
    if config.EXTRA_PORTS:
        for port, like, rule_count in config.EXTRA_PORTS:
            print(f"  + {port} via IPS_EXTRA_PORTS, inheriting {rule_count} "
                  f"signature(s) from port {like}")
    print()
    print("Press Ctrl+C to stop...\n")


_PORT_NAMES = {
    21: "FTP", 22: "SSH", 25: "SMTP", 80: "HTTP", 389: "LDAP", 443: "HTTPS",
    636: "LDAP-SSL", 3306: "MySQL", 5432: "PostgreSQL",
}


def _describe_ports(ports) -> str:
    """Render the ports actually being captured.

    This line used to be a hardcoded string listing nine ports. It was
    printed whatever the rules said, so it was right only by coincidence and
    would have gone on asserting those nine after any change to the
    signatures or to IPS_EXTRA_PORTS -- a startup banner confidently
    describing a configuration that no longer existed.
    """
    return ", ".join(
        f"{p} ({_PORT_NAMES[p]})" if p in _PORT_NAMES else str(p) for p in ports
    ) or "none"


def _print_shutdown_summary(stats: dict[str, Any],
                            captured: int | None = None) -> None:
    print("\n" + "=" * 60)
    print("IPS SHUTDOWN - PERFORMANCE SUMMARY")
    print("=" * 60)
    log_event(f"IPS stopped. Statistics: {stats}", event_type="INFO")
    if captured is not None:
        # scapy's own delivered-to-prn count. Separate from ours because
        # `packets_processed` counts worker completions and queue-full drops,
        # so the two diverging is itself the diagnosis: captured >> inspected
        # means the pipeline is the bottleneck, captured == 0 means the
        # capture never delivered anything.
        print(f"Total Packets Captured: {captured}")
    print(f"Total Packets Processed: {stats['packets_processed']}")
    print(f"Avg Throughput: {stats['packets_per_second']} packets/sec")
    print(f"Avg Detection Time: {stats['avg_detection_time_ms']}ms")
    algo_type = "Aho-Corasick" if pattern_matcher.use_ahocorasick else "Naive String Matching"
    print(f"Pattern Matching Algorithm: {algo_type}")
    print(f"Worker Threads: {_NUM_WORKERS}")
    print("=" * 60 + "\n")


def _preflight() -> str | None:
    """Reasons not to start, as a message for the operator.

    Returns None when it is safe to go. Checked before the banner, so a
    refusal is the first and only thing printed rather than being scrolled
    off by startup noise.
    """
    if config.REQUIRE_BLOCK_CONFIRMATION:
        return (
            f"Refusing to start.\n"
            f"\n"
            f"  Mode 'block' on interface {config.INTERFACE!r}, which is not "
            f"loopback.\n"
            f"\n"
            f"A detection installs a real firewall rule against the source "
            f"address.\n"
            f"On Windows that rule persists across reboots. If a signature "
            f"fires on\n"
            f"your default gateway or DNS resolver, this machine loses the "
            f"network and\n"
            f"stays that way.\n"
            f"\n"
            f"Pick one:\n"
            f"  IPS_MODE=alert                 detect and log, install "
            f"nothing  <- start here\n"
            f"  IPS_ALLOWED_IPS=<gw>,<dns>     never block these\n"
            f"  IPS_CONFIRM_BLOCK=1            yes, really block on live "
            f"traffic\n"
            f"\n"
            f"Anything already blocked:  python tools/unblock.py --list"
        )

    if config.BLOCK_WITHOUT_ALLOWLIST:
        return (
            f"Refusing to start.\n"
            f"\n"
            f"  Mode 'block' on interface {config.INTERFACE!r} with an empty "
            f"IPS_ALLOWED_IPS.\n"
            f"\n"
            f"Your own address would be blockable. A few forged packets "
            f"carrying a\n"
            f"signature are enough to firewall you off this machine.\n"
            f"\n"
            f"  IPS_ALLOWED_IPS=<your ip>,<gw>,<dns>"
        )

    if config.UNCAPPED_LIVE_BLOCKING:
        return (
            f"Refusing to start.\n"
            f"\n"
            f"  Mode 'block' with IPS_FIREWALL=iptables on interface "
            f"{config.INTERFACE!r}.\n"
            f"\n"
            f"Each block would be a permanent INPUT rule with no timeout and "
            f"no cap.\n"
            f"On an internet-facing host that is thousands of rules a day.\n"
            f"\n"
            f"  IPS_FIREWALL=ipset   (apt install ipset; IPS_BLOCK_TIMEOUT, "
            f"IPS_BLOCK_MAX)"
        )

    if config.IPSD_ONLY_FIREWALL:
        return (
            f"Refusing to start.\n"
            f"\n"
            f"  Mode 'block' with IPS_FIREWALL=nftables, which only ipsd (the "
            f"Rust sensor)\n"
            f"  can do.\n"
            f"\n"
            f"  ipsd run               the same settings, the same rules\n"
            f"  IPS_FIREWALL=ipset     to block with this sensor"
        )

    # An interface whose name says loopback but which cannot carry captured
    # loopback traffic. Refusing beats binding to it and reporting silence:
    # on Windows this is the single most likely way to get a clean-looking
    # run with zero packets.
    if (config.is_loopback_interface(config.INTERFACE)
            and not config.is_capturable_loopback(config.INTERFACE)):
        return (
            f"Refusing to start.\n"
            f"\n"
            f"  Interface {config.INTERFACE!r} is a loopback adapter that "
            f"cannot be\n"
            f"  captured on. Npcap delivers loopback traffic via "
            f"\\Device\\NPF_Loopback.\n"
            f"\n"
            f"Binding here would capture nothing and report a clean run.\n"
            f"\n"
            f"Find the right name:\n"
            f"  python -c \"from scapy.all import conf; "
            f"print(conf.loopback_name)\"\n"
            f"then set IPS_INTERFACE to it, or unset IPS_INTERFACE to let "
            f"the default resolve."
        )

    # Compile the filter before capture starts.
    #
    # Without this, libpcap only sees the expression inside the capture
    # thread, where `setfilter` failing leaves `running` True and the reason
    # in an attribute nothing read. Compiling here turns a rejected filter
    # into a startup refusal naming the expression, which is the difference
    # between a one-line error and an afternoon.
    if config.BPF_FILTER:
        try:
            from scapy.arch.common import compile_filter
            compile_filter(config.BPF_FILTER)
        except ImportError:
            pass  # no libpcap bindings here; the capture path will report it
        except Exception as exc:
            return (
                f"Refusing to start.\n"
                f"\n"
                f"  The capture filter was rejected: {exc}\n"
                f"\n"
                f"  {config.BPF_FILTER}\n"
                f"\n"
                f"The filter is built from the ports every signature covers, "
                f"plus\nanything in IPS_EXTRA_PORTS. Check IPS_EXTRA_PORTS for "
                f"a malformed entry."
            )

    names = config.available_interfaces()
    if names and config.INTERFACE not in names:
        listing = "\n".join(f"    {n}" for n in names)
        return (
            f"Refusing to start.\n"
            f"\n"
            f"  Interface {config.INTERFACE!r} does not exist on this "
            f"machine.\n"
            f"\n"
            f"Available:\n{listing}\n"
            f"\n"
            f"Set one with IPS_INTERFACE. On Windows, loopback capture needs "
            f"the\n"
            f"Npcap loopback adapter, which is an option in the Npcap "
            f"installer."
        )
    return None


def start_sniffing() -> None:
    problem = _preflight()
    if problem:
        print(problem, file=sys.stderr)
        raise SystemExit(2)

    _print_startup_banner()

    workers: list[threading.Thread] = []
    for i in range(_NUM_WORKERS):
        t = threading.Thread(target=_worker, name=f"ips-worker-{i}", daemon=True)
        t.start()
        workers.append(t)

    started = time.monotonic()
    interrupted = False

    # AsyncSniffer, not sniff().
    #
    # sniff() blocks inside libpcap's native read loop, and CPython can only
    # run the SIGINT handler between bytecodes -- so on a quiet interface
    # Ctrl+C was queued and not delivered until a packet happened to arrive
    # and return the call. On idle loopback that is never, and the only way
    # out was killing the window. AsyncSniffer puts the capture on its own
    # thread and leaves the main thread in Python, where Ctrl+C lands
    # immediately. It is also the only place a heartbeat can run: nothing in
    # the old design executed between packets.
    #
    # `timeout` is deliberately NOT passed here: AsyncSniffer rejects the
    # keyword outright ("'timeout' isn't supported with AsyncSniffer"), and
    # it rejects it by presence, so even `timeout=None` raises. The wait loop
    # enforces it instead, which is the better home for it anyway -- one
    # place decides when the capture ends, rather than scapy and the loop
    # each holding half the answer.
    sniffer = AsyncSniffer(
        iface=config.INTERFACE,
        prn=packet_callback,
        filter=config.BPF_FILTER or None,
        store=config.PACKET_PROCESSING_CONFIG["store_packets"],
    )
    failure: BaseException | None = None
    try:
        sniffer.start()
        failure = _wait_for_capture(
            sniffer, timeout=config.PACKET_PROCESSING_CONFIG["timeout"])
    except KeyboardInterrupt:
        interrupted = True
        print()  # the ^C lands mid-line otherwise
        log_event("Interrupt received, stopping capture", event_type="INFO")
    finally:
        try:
            sniffer.stop()
        except Exception as exc:
            # NOT discarded. On scapy >= 2.6 `stop()` joins the capture thread
            # and re-raises whatever killed it, so this is frequently the only
            # place the real reason is reachable. Swallowing it here is what
            # turned "the filter was rejected" into sixty seconds of
            # "nothing seen yet".
            failure = failure or exc
        for _ in workers:
            _packet_queue.put(None)
        for t in workers:
            t.join(timeout=2)
        # Detections still queued for the SIEM go out before the summary.
        siem.flush(timeout=2.0)
        unsent = siem.unsent()
        if unsent:
            print(f"[siem] {unsent} detection(s) were not sent to the "
                  f"SIEM. ips_events.log has them.")
        stats = metrics.get_stats()
        _print_shutdown_summary(stats, captured=getattr(sniffer, "count", None))
        if failure is not None:
            _report_capture_failure(failure)
        else:
            _warn_if_capture_never_started(
                stats,
                elapsed=time.monotonic() - started,
                interrupted=interrupted,
                captured=getattr(sniffer, "count", None),
            )
    if failure is not None:
        raise SystemExit(3)


def capture_failure(sniffer) -> BaseException | None:
    """Why the capture is not running, or None if it is.

    `AsyncSniffer.running` does NOT mean what it looks like. scapy sets it as
    the first statement of the capture thread's body -- before the interface
    is resolved, before the pcap socket is opened, and before the BPF filter
    is installed. If the thread then raises (unknown interface, a filter the
    driver rejects, no permission), `running` stays True forever, because the
    line that clears it sits after the `try` block the exception escaped.

    The sole record is `self.exception`. Reading it is the difference between
    a startup error and an hour of guessing: a capture that died in its first
    millisecond is otherwise indistinguishable from a quiet network, and
    every heartbeat we print asserts liveness we never verified.

    Checked across scapy 2.4.5, 2.5.0, 2.6.1 and 2.7.0 -- `running = True`
    is the first statement of `_run` in all of them, so this is not a
    version-specific quirk to wait out.
    """
    exception = getattr(sniffer, "exception", None)
    if exception is not None:
        return exception

    thread = getattr(sniffer, "thread", None)
    if (thread is not None and not thread.is_alive()
            and getattr(sniffer, "running", False)):
        # Thread gone while the flag still claims otherwise, and with nothing
        # in `.exception`. Rare, but reporting it beats looping forever on a
        # flag whose subject no longer exists.
        return RuntimeError(
            "capture thread exited without reporting an error")
    return None


def _report_capture_failure(failure: BaseException) -> None:
    """Print the reason capture never ran, with the next step for each kind."""
    text = str(failure)
    print(
        f"\nCAPTURE FAILED -- no packets were ever inspected.\n"
        f"\n"
        f"  {type(failure).__name__}: {text}\n"
        f"\n"
        f"  Interface: {config.INTERFACE!r}\n"
        f"  Filter:    {config.BPF_FILTER or '(none)'}\n",
        file=sys.stderr,
    )
    lowered = text.casefold()
    if "filter" in lowered:
        print(
            "The capture filter was rejected. Npcap's loopback device uses a\n"
            "different link type to an Ethernet adapter and does not accept\n"
            "every expression libpcap compiles. Confirm by capturing without\n"
            "one:\n"
            "  python -c \"from scapy.all import conf,sniff; "
            "print(len(sniff(iface=conf.loopback_name, timeout=10)))\"",
            file=sys.stderr,
        )
    elif "not found" in lowered or "no such" in lowered:
        names = config.available_interfaces()
        listing = "\n".join(f"    {n}" for n in names) or "    (none found)"
        print(f"The interface does not exist. Available:\n{listing}\n"
              f"Set one with IPS_INTERFACE.", file=sys.stderr)
    elif "permission" in lowered or "denied" in lowered or "operation not" in lowered:
        print("Permission denied opening the capture device. On Windows this\n"
              "needs an elevated prompt unless Npcap was installed without\n"
              "the Administrators-only restriction.", file=sys.stderr)


def _wait_for_capture(sniffer, timeout: float | None = None) -> BaseException | None:
    """Wait for the capture to end. Returns why it failed, or None.

    Polls on a short tick rather than joining the thread: a bare join would
    put the main thread back into a blocking call and reintroduce the exact
    Ctrl+C problem AsyncSniffer is here to fix.

    `timeout` is enforced here rather than by scapy, which refuses the
    keyword on AsyncSniffer. None means run until interrupted.

    The heartbeat exists because an IPS watching a quiet interface and an
    IPS that is silently dead look identical -- which is how `timeout: 0`
    went unnoticed. A line every interval, whether or not traffic arrived,
    means the absence of output is itself information.
    """
    tick = 0.25
    next_beat = time.monotonic() + config.HEARTBEAT_SECONDS if config.HEARTBEAT_SECONDS else None
    deadline = time.monotonic() + timeout if timeout else None

    # Checked before the first sleep as well as inside the loop: a filter the
    # driver rejects fails within milliseconds of start(), and waiting a full
    # tick to notice means a heartbeat may print "sniffing" first.
    failure = capture_failure(sniffer)
    if failure is not None:
        return failure

    while getattr(sniffer, "running", False):
        time.sleep(tick)
        failure = capture_failure(sniffer)
        if failure is not None:
            return failure
        if deadline is not None and time.monotonic() >= deadline:
            log_event(f"Capture timeout of {timeout}s reached", event_type="INFO")
            return None
        if next_beat is None:
            continue
        now = time.monotonic()
        if now >= next_beat:
            _print_heartbeat(sniffer)
            # Advance from the deadline, not from now, so the interval does
            # not drift later by one tick on every beat.
            next_beat += config.HEARTBEAT_SECONDS
            if next_beat < now:  # long stall; don't burst to catch up
                next_beat = now + config.HEARTBEAT_SECONDS
    return capture_failure(sniffer)


def _print_heartbeat(sniffer=None) -> None:
    """One line reporting the state of a capture that has been verified live.

    Takes the sniffer so it can report scapy's own delivered-packet count
    alongside ours. The previous version claimed to prove the thread was
    alive while checking nothing of the sort -- see capture_failure().

    Carries the packet count and rate as well as the word, because "still
    running" and "still running and seeing nothing" are different situations
    and the operator should not have to wait for the shutdown summary to
    tell them apart.
    """
    stats = metrics.get_stats()
    seen = stats.get("packets_processed", 0)
    rate = stats.get("packets_per_second", 0)
    queued = _packet_queue.qsize()
    # scapy's own count of packets handed to prn. Reported beside ours
    # because "the capture delivered nothing" and "the inspection pipeline
    # ate everything" are different faults that our counter alone conflates.
    captured = getattr(sniffer, "count", None) if sniffer is not None else None
    detail = f"{seen:,} packets, {rate:g}/s"
    if captured is not None and captured != seen:
        detail = f"{captured:,} captured, {seen:,} inspected, {rate:g}/s"
    if queued:
        detail += f", {queued:,} queued"
    # Only when nothing has arrived at all. `packets_processed` counts what
    # the workers finished, so a backlog means packets are very much being
    # seen -- saying otherwise next to a non-zero queue depth would be
    # flatly self-contradicting, and would point at the capture when the
    # real problem was downstream.
    if not seen and not queued:
        detail += " -- nothing seen yet"
    log_event(f"sniffing -- {detail}", event_type="INFO")


def _warn_if_capture_never_started(stats, *, elapsed: float, interrupted: bool,
                                   captured: int | None = None) -> None:
    """Say so when a capture ran and inspected nothing.

    The predicate used to be "returned on its own inside two seconds", on the
    reasoning that nothing legitimate makes a capture do that. With
    AsyncSniffer that is simply false: a capture that dies in its first
    millisecond leaves `running` True, so the wait loop spins until the
    timeout or Ctrl+C -- both of which the old guard treated as proof of a
    normal run. It was unreachable for exactly the failure it was written
    for, and a 60-second run that saw nothing printed no warning at all.

    The predicate is now about the outcome rather than the duration: a run
    that ends having captured nothing, with a filter in force, is worth
    flagging however long it lasted. Ctrl+C still suppresses it only when
    something was actually seen, because "I stopped it after a minute of
    silence" is the case that most needs the message.
    """
    if stats.get("packets_processed") or captured:
        return
    # A filter is the thing most likely to silently exclude everything. With
    # no filter in force, zero packets on a genuinely idle interface is
    # ordinary and warning about it would be noise.
    if not config.BPF_FILTER and interrupted:
        return

    print(
        f"\n"
        f"WARNING: capture ran for {elapsed:.1f}s and inspected no packets.\n"
        f"\n"
        f"  Interface: {config.INTERFACE!r}\n"
        f"  Timeout:   {config.PACKET_PROCESSING_CONFIG['timeout']!r} "
        f"(None means run until stopped)\n"
        f"\n"
        f"  Filter:    {config.BPF_FILTER or '(none)'}\n"
        f"\n"
        f"Most likely one of:\n"
        f"  - the capture filter excludes everything on this link type\n"
        f"  - the interface cannot be captured on (wrong name, or Npcap "
        f"lacks loopback support)\n"
        f"  - the traffic never traverses this interface (a VM or container\n"
        f"    may publish a port without the packets crossing host loopback)\n"
        f"  - the process lacks privileges and the driver returned nothing\n"
        f"\n"
        f"Check capture independently:\n"
        f"  python -c \"from scapy.all import conf,sniff; "
        f"print(len(sniff(iface=conf.loopback_name, timeout=5)))\"",
        file=sys.stderr,
    )


def _is_privileged() -> bool:
    """Return True if the current process can capture raw packets."""
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _main() -> None:
    """Console-script entry point (`ips-sniffer`), and the `__main__` body.

    A named function so pyproject.toml can point at it, which is what lets
    the IPS be launched without knowing where it lives on disk.
    """
    if not _is_privileged():
        raise SystemExit(
            "Error: Run as root (Linux/macOS) or Administrator (Windows).")
    start_sniffing()


if __name__ == "__main__":
    # Running this file directly puts THIS directory on sys.path, not the
    # repository root -- so `import Configurations.config` at the top of the
    # file fails before execution ever reaches here. The guard below cannot
    # fix that for itself; it is here for the case where the package is
    # importable but the repo root is not on the path, and the real fix is
    # `pip install -e .` plus the `ips-sniffer` entry point.
    _main()

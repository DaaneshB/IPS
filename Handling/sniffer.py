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
from scapy.all import sniff, IP, TCP, UDP, Raw

if not AHOCORASICK_AVAILABLE:
    print("Warning: pyahocorasick not installed. Falling back to naive pattern matching.")
    print("Install with: pip install pyahocorasick")


metrics = PerformanceMetrics()
threshold_tracker = ThresholdTracker()
pattern_matcher = PatternMatcher(
    config.RULES,
    on_error=lambda msg: log_event(msg, event_type="ERROR"),
)

# Worker queue for multi-threaded packet inspection
_packet_queue: queue.Queue[Optional[tuple[str, str, int]]] = queue.Queue(maxsize=config.QUEUE_MAXSIZE)
_NUM_WORKERS = config.NUM_WORKERS


def check_packet(payload: str, dst_port: int) -> tuple[Optional[dict], float]:
    return pattern_matcher.find_matches(payload, dst_port)


def _process_packet(payload: str, src_ip: str, dst_port: int) -> None:
    """Inspect a single decoded packet and trigger response if matched."""
    matched_rule, detection_time = check_packet(payload, dst_port)
    metrics.record_packet(detection_time)

    if matched_rule:
        log_event(
            f"Detected {matched_rule['name']} from {src_ip}:{dst_port} in {detection_time*1000:.2f}ms",
            event_type="ALERT",
            src_ip=src_ip,
            attack_type=matched_rule["name"],
            port=dst_port,
            response_time=detection_time,
        )

        if src_ip in config.ALLOWED_IPS:
            # Allow-listed: still emit, as observed. Suppressing it entirely
            # would make an allow-list entry indistinguishable from a
            # detection gap when reviewing SIEM coverage.
            siem.emit_detection(
                rule=matched_rule, src_ip=src_ip, dst_port=dst_port,
                payload=payload, blocked=False, response_time_s=detection_time,
            )
            return

        # Evaluated once and reused: should_block() advances the sliding
        # window, so calling it a second time for the SIEM would double-count
        # the hit and trip the threshold early.
        will_block = config.MODE == "block" and threshold_tracker.should_block(src_ip)

        if will_block:
            block_ip(src_ip, attack_type=matched_rule["name"], port=dst_port, response_time=detection_time)

        # Carries the block *decision*, not the firewall result -- block_ip()
        # is asynchronous and the outcome isn't known yet. A failed block still
        # surfaces: post_detection logs it as ERROR, which soc_core.mappers.ops
        # turns into a block_failure on the sensor-health panel.
        siem.emit_detection(
            rule=matched_rule, src_ip=src_ip, dst_port=dst_port,
            payload=payload, blocked=will_block, response_time_s=detection_time,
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


def packet_callback(packet: Any) -> None:
    """Scapy callback: extract fields and enqueue for worker threads."""
    try:
        if not packet.haslayer(IP):
            metrics.record_packet()
            return

        if packet.haslayer(TCP):
            dst_port = packet[TCP].dport
        elif packet.haslayer(UDP):
            dst_port = packet[UDP].dport
        else:
            metrics.record_packet()
            return

        src_ip: str = packet[IP].src

        if packet.haslayer(Raw):
            try:
                payload = packet[Raw].load.decode("utf-8", errors="ignore")
                _packet_queue.put_nowait((payload, src_ip, dst_port))
            except queue.Full:
                metrics.record_packet()
                _note_drop()
            except Exception as e:
                metrics.record_packet()
                log_event(f"Error decoding payload: {e}", event_type="ERROR", src_ip=src_ip)
        else:
            metrics.record_packet()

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
    print(
        "\nMonitoring ports: 21 (FTP), 22 (SSH), 25 (SMTP), 80 (HTTP), "
        "443 (HTTPS), 389 (LDAP), 636 (LDAP-SSL), 3306 (MySQL), 5432 (PostgreSQL)\n"
    )
    print("Press Ctrl+C to stop...\n")


def _print_shutdown_summary(stats: dict[str, Any]) -> None:
    print("\n" + "=" * 60)
    print("IPS SHUTDOWN - PERFORMANCE SUMMARY")
    print("=" * 60)
    log_event(f"IPS stopped. Statistics: {stats}", event_type="INFO")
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

    try:
        sniff(
            iface=config.INTERFACE,
            prn=packet_callback,
            filter=config.BPF_FILTER or None,
            store=config.PACKET_PROCESSING_CONFIG["store_packets"],
            timeout=config.PACKET_PROCESSING_CONFIG["timeout"],
        )
    except KeyboardInterrupt:
        pass
    finally:
        for _ in workers:
            _packet_queue.put(None)
        for t in workers:
            t.join(timeout=2)
        _print_shutdown_summary(metrics.get_stats())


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

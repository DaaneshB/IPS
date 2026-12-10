"""Tests for PerformanceMetrics and ThresholdTracker."""
import time

import Handling.metrics as metrics_mod
from Handling.metrics import PerformanceMetrics, ThresholdTracker


def test_record_packet_counts_and_reports():
    m = PerformanceMetrics(window_size=1000)
    for _ in range(5):
        m.record_packet()
    stats = m.get_stats()
    assert stats["packets_processed"] == 5
    assert set(stats) == {"packets_processed", "packets_per_second", "avg_detection_time_ms"}


def test_detection_times_average_only_nonzero_samples():
    m = PerformanceMetrics(window_size=1000)
    m.record_packet(0.010)   # 10 ms
    m.record_packet(0.020)   # 20 ms
    m.record_packet(0)       # ignored, not a detection
    stats = m.get_stats()
    assert stats["packets_processed"] == 3
    assert stats["avg_detection_time_ms"] == 15.0


def test_throughput_is_computed_on_a_wall_clock_interval():
    """The rate rolls on elapsed time, not on every Nth packet.

    The count-based version reported 0 until the 1000th packet arrived, which
    is most of the life of a quiet sensor.
    """
    m = PerformanceMetrics(window_size=10, rate_interval=0.05)
    for _ in range(10):
        m.record_packet()
    time.sleep(0.06)
    m.record_packet()
    assert m.get_stats()["packets_per_second"] > 0


def test_should_block_only_after_threshold_reached():
    t = ThresholdTracker(count=3, window=60)
    assert t.should_block("10.0.0.1") is False
    assert t.should_block("10.0.0.1") is False
    assert t.should_block("10.0.0.1") is True


def test_threshold_is_tracked_per_ip():
    t = ThresholdTracker(count=2, window=60)
    assert t.should_block("10.0.0.1") is False
    # a different IP has its own independent counter
    assert t.should_block("10.0.0.2") is False
    assert t.should_block("10.0.0.1") is True


def test_state_resets_after_block():
    t = ThresholdTracker(count=2, window=60)
    t.should_block("10.0.0.1")
    assert t.should_block("10.0.0.1") is True
    # after firing, the counter starts fresh rather than blocking every packet
    assert t.should_block("10.0.0.1") is False


def test_hits_outside_window_do_not_accumulate(monkeypatch):
    clock = {"now": 1000.0}
    monkeypatch.setattr(metrics_mod.time, "time", lambda: clock["now"])
    t = ThresholdTracker(count=3, window=60)
    assert t.should_block("10.0.0.1") is False
    clock["now"] += 61  # first hit ages out of the window
    assert t.should_block("10.0.0.1") is False
    clock["now"] += 61  # second hit ages out too
    # despite three total calls, no two fall inside the same 60s window
    assert t.should_block("10.0.0.1") is False


def test_sweep_evicts_fully_expired_ip_entries(monkeypatch):
    clock = {"now": 5000.0}
    monkeypatch.setattr(metrics_mod.time, "time", lambda: clock["now"])
    t = ThresholdTracker(count=10, window=60)
    t.should_block("10.0.0.9")
    assert "10.0.0.9" in t.hits
    # advance past the window and past the sweep interval, then touch another IP
    clock["now"] += 60 + ThresholdTracker._SWEEP_INTERVAL + 1
    t.should_block("10.0.0.10")
    assert "10.0.0.9" not in t.hits


def test_rate_is_available_before_the_packet_window_fills():
    """999 packets used to report a rate of 0 -- the number looked like a dead
    sensor while the sensor was working."""
    m = PerformanceMetrics(window_size=1000, rate_interval=0.05)
    for _ in range(50):
        m.record_packet()
    time.sleep(0.06)
    assert m.get_stats()["packets_per_second"] > 0


def test_rate_decays_to_zero_when_traffic_stops():
    """A sensor that stopped receiving an hour ago kept reporting its last
    throughput, because nothing recomputed it. "Is this still seeing traffic?"
    is the question this number looks like it answers."""
    m = PerformanceMetrics(window_size=10, rate_interval=0.05)
    for _ in range(20):
        m.record_packet()
    time.sleep(0.06)
    assert m.get_stats()["packets_per_second"] > 0
    time.sleep(0.12)
    assert m.get_stats()["packets_per_second"] == 0


def test_tracked_sources_are_bounded_under_a_spoofed_spray():
    """Source addresses are read off the wire and trivially spoofed. An
    unbounded tracker retained one entry per distinct source -- 200,000
    entries and 145 MB from a 0.7 s spray. The cheapest way to defeat an IPS
    should not be to exhaust the IPS."""
    t = ThresholdTracker(count=5, window=60, max_tracked=1000)
    for i in range(50_000):
        t.should_block(f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}")
    assert len(t.hits) <= 1000, f"retained {len(t.hits)} entries"
    assert t.evictions > 0, "eviction must be recorded, not silent"


def test_memory_stays_flat_across_repeated_sprays():
    t = ThresholdTracker(count=5, window=60, max_tracked=500)
    sizes = []
    for round_number in range(3):
        for i in range(20_000):
            t.should_block(f"172.{round_number}.{i >> 8 & 255}.{i & 255}")
        sizes.append(len(t.hits))
    assert max(sizes) <= 500, sizes


def test_a_repeat_attacker_still_blocks_during_a_spray():
    """Eviction is singletons-first, then least-recently-seen.

    A sprayer produces one-hit entries; an address actually attacking
    accumulates hits and outranks them. If this failed, the bound would have
    converted a memory bug into a detection bug -- a worse trade than the one
    it was fixing.

    Uses the real default cap. An earlier version of this test used a cap 500
    times smaller and "proved" the attacker was evicted; it was measuring an
    artefact of the test, not the design.
    """
    t = ThresholdTracker(count=3, window=60)        # default max_tracked
    attacker = "198.51.100.9"
    blocked = False
    for i in range(20_000):
        t.should_block(f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}")
        if i % 500 == 0 and t.should_block(attacker):
            blocked = True
            break
    assert blocked, "a persistent attacker must still trip the threshold"


def test_an_attacker_slower_than_the_eviction_rate_can_evade():
    """The honest limit of bounded state, pinned so it is a known property
    rather than a surprise.

    If an attacker's hit rate falls far below the rate at which the cap is
    churning, their counter is evicted between hits and the threshold never
    fires. No bounded tracker can avoid this -- the alternative is the
    unbounded version that an attacker can kill outright.

    What makes it survivable is that the condition is *visible*: churn this
    heavy drives `evictions` up, and a spike there is itself the signal that
    someone is spraying. The SIEM alerts on that rather than on the blocks
    that are not happening.
    """
    t = ThresholdTracker(count=3, window=60, max_tracked=100)
    attacker = "198.51.100.9"
    blocked = False
    for i in range(20_000):
        t.should_block(f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}")
        if i % 500 == 0 and t.should_block(attacker):
            blocked = True
            break
    assert not blocked, "if this now passes, the limit moved -- update the docs"
    assert t.get_stats()["evictions"] > 0, "the condition must be observable"


def test_eviction_stays_amortized_constant_per_packet():
    """Evicting to exactly the cap made every insert trigger a full O(n) scan,
    so the hot path went quadratic and a 200k spray stopped finishing. The
    low-water mark is what keeps the per-packet cost flat."""
    timings = []
    for n in (20_000, 80_000):
        t = ThresholdTracker(count=5, window=60, max_tracked=5_000)
        start = time.time()
        for i in range(n):
            t.should_block(f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}")
        timings.append((time.time() - start) / n)
    # Quadratic growth would show as a large per-packet increase; allow 3x for
    # scheduler noise on a shared runner.
    assert timings[1] < timings[0] * 3, f"per-packet cost grew: {timings}"


def test_sweep_runs_on_the_blocking_path_too():
    """It previously returned early when blocking, so a sustained attack that
    kept tripping the threshold never reclaimed anything."""
    t = ThresholdTracker(count=2, window=60, max_tracked=50)
    for i in range(2_000):
        ip = f"203.0.113.{i % 200}"
        t.should_block(ip)
        t.should_block(ip)      # second hit trips the threshold
    assert len(t.hits) <= 50


def test_tracker_reports_its_own_state():
    t = ThresholdTracker(count=5, window=60, max_tracked=10)
    for i in range(100):
        t.should_block(f"10.0.0.{i}")
    stats = t.get_stats()
    assert stats["max_tracked"] == 10
    assert stats["tracked_sources"] <= 10
    assert stats["evictions"] > 0

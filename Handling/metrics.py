from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from typing import Any, Optional

import Configurations.config as config


class PerformanceMetrics:
    """Thread-safe throughput and detection-latency counters.

    Extracted from sniffer so tests exercise the production class directly
    without importing scapy on the capture side.
    """

    #: How often the rate is recomputed, in seconds.
    #:
    #: Wall clock, not every Nth packet. Recomputing on a packet count meant
    #: the rate read 0 until the 1,000th packet arrived and then never changed
    #: again while idle -- so a sensor that stopped receiving traffic an hour
    #: ago still reported its last throughput. "Is this still seeing traffic?"
    #: is the question the number looks like it answers.
    RATE_INTERVAL: float = 1.0

    def __init__(self, window_size: int = 1000,
                 rate_interval: Optional[float] = None) -> None:
        self.packet_count: int = 0
        self.detection_times: deque[float] = deque(maxlen=window_size)
        self.packets_per_second: float = 0
        self.window_size = window_size
        self.rate_interval = (rate_interval if rate_interval is not None
                              else self.RATE_INTERVAL)
        self._window_start: float = time.time()
        self._window_packets: int = 0
        self._lock = threading.Lock()

    def reset(self) -> None:
        """Clear every counter.

        Added for tests, which share a module-global instance: without it,
        any assertion about "nothing seen yet" passed or failed depending on
        test ordering. A test file worked around this with
        `metrics.reset() if hasattr(metrics, "reset") else None`, which did
        nothing at all, since no such method existed.
        """
        with self._lock:
            self.packet_count = 0
            self.detection_times.clear()
            self.packets_per_second = 0
            self._window_start = time.time()
            self._window_packets = 0

    def record_packet(self, detection_time: float = 0) -> None:
        with self._lock:
            self.packet_count += 1
            self._window_packets += 1
            if detection_time > 0:
                self.detection_times.append(detection_time)
            self._refresh_rate_locked(time.time())

    def _refresh_rate_locked(self, now: float) -> None:
        """Roll the rate window if enough wall-clock time has passed."""
        elapsed = now - self._window_start
        if elapsed < self.rate_interval:
            return
        self.packets_per_second = self._window_packets / elapsed if elapsed > 0 else 0
        self._window_start = now
        self._window_packets = 0

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            # Roll on read too. Without this an idle sensor keeps reporting
            # the last rate it saw, because nothing calls record_packet().
            self._refresh_rate_locked(time.time())
            avg_detection = (
                sum(self.detection_times) / len(self.detection_times)
                if self.detection_times else 0
            )
            return {
                "packets_processed": self.packet_count,
                "packets_per_second": round(self.packets_per_second, 2),
                "avg_detection_time_ms": round(avg_detection * 1000, 3),
            }


class ThresholdTracker:
    """Sliding-window counter per source address, with bounded state.

    The bound is the point. `hits` is keyed by a source address read straight
    off the wire, which is attacker-controlled and trivially spoofed in a
    flood. An unbounded version retained one entry per distinct source:
    measured at 200,000 entries and 145 MB from a single 0.7 s spray, with
    reclamation happening at most once every 30 seconds. At the sensor's
    advertised 10,000 packets/second that is 300,000 entries before the first
    sweep, and nothing to stop the next 300,000.

    The cheapest way to defeat an IPS should not be to exhaust the IPS.
    """

    _SWEEP_INTERVAL: float = 30.0

    #: Maximum distinct source addresses tracked at once.
    #:
    #: 50,000 is far more than any real attack needs -- the threshold fires at
    #: a handful of hits from one address -- and small enough to bound memory
    #: at a few megabytes.
    MAX_TRACKED: int = 50_000

    def __init__(self, count: Optional[int] = None, window: Optional[int] = None,
                 max_tracked: Optional[int] = None) -> None:
        self._count_override = count
        self._window_override = window
        self.max_tracked = max_tracked if max_tracked is not None else self.MAX_TRACKED
        # OrderedDict, not defaultdict: eviction needs an ordering, and the
        # default-construct behaviour is what created an entry per source in
        # the first place.
        self.hits: "OrderedDict[str, deque[float]]" = OrderedDict()
        self.evictions: int = 0
        self._lock = threading.Lock()
        self._last_sweep: float = time.time()

    @property
    def count(self) -> int:
        return self._count_override if self._count_override is not None else config.THRESHOLD_COUNT

    @property
    def window(self) -> int:
        return self._window_override if self._window_override is not None else config.THRESHOLD_WINDOW_SECONDS

    def should_block(self, ip: str) -> bool:
        now = time.time()
        window = self.window
        count = self.count
        with self._lock:
            q = self.hits.get(ip)
            if q is None:
                q = deque()
                self.hits[ip] = q
            else:
                # Mark as recently seen. Eviction is least-recently-seen, so
                # an address actually attacking -- hit repeatedly -- stays
                # resident while a sprayer's singletons go first.
                self.hits.move_to_end(ip)

            while q and now - q[0] > window:
                q.popleft()
            q.append(now)
            if len(q) >= count:
                # Reset so a blocked address doesn't retain state.
                del self.hits[ip]
                # Sweep on the blocking path too. Previously this returned
                # early, so a sustained attack that kept tripping the
                # threshold never reclaimed anything.
                self._sweep_locked(now, window)
                return True
            self._sweep_locked(now, window)
            return False

    def _sweep_locked(self, now: float, window: float) -> None:
        """Reclaim expired entries, then enforce the cap.

        Called under self._lock. Triggered by *either* elapsed time or size:
        time alone let 30 seconds of spray accumulate unbounded, and at the
        sensor's advertised rate 30 seconds is the whole problem.

        The hot path stays O(1) amortized -- a full sweep runs only when one
        of the two triggers fires.
        """
        over_cap = len(self.hits) > self.max_tracked
        if not over_cap and now - self._last_sweep < self._SWEEP_INTERVAL:
            return
        self._last_sweep = now

        # Evict down to a low-water mark, not to exactly the cap.
        #
        # Without the gap, a spray sits permanently one entry over the cap and
        # every single insert triggers a full sweep -- the scan is O(n), so
        # the hot path became O(n squared) and a 200k spray stopped finishing
        # at all. With it, a sweep happens once per 10% of the cap and the
        # amortized cost per packet is back to O(1).
        low_water = max(1, int(self.max_tracked * 0.9))

        expired = [ip for ip, q in self.hits.items() if not q or now - q[-1] > window]
        for ip in expired:
            del self.hits[ip]

        # Still over after reclaiming? Evict, singletons first.
        #
        # Plain least-recently-seen is not enough: a spray touches the cap
        # between a real attacker's hits, so the attacker -- seen 500 sources
        # ago -- is itself among the least recent and gets evicted. The bound
        # would then have converted a memory bug into a detection bug, which
        # is a worse trade than the one it was fixing.
        #
        # An address with one hit in the window is what a sprayer produces. An
        # address with several is a candidate attacker. So singletons go
        # first, oldest-seen among them, and only then does it fall back to
        # least-recently-seen across the rest.
        if len(self.hits) > self.max_tracked:
            singletons = [ip for ip, q in self.hits.items() if len(q) <= 1]
            for ip in singletons:
                if len(self.hits) <= low_water:
                    break
                del self.hits[ip]
                self.evictions += 1
        while len(self.hits) > low_water:
            self.hits.popitem(last=False)
            self.evictions += 1

    def get_stats(self) -> dict[str, Any]:
        """Tracker state, for the shutdown summary and the health panel."""
        with self._lock:
            return {
                "tracked_sources": len(self.hits),
                "max_tracked": self.max_tracked,
                "evictions": self.evictions,
            }

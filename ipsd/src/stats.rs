//! What happened to every packet. A sensor that skips traffic must say how
//! much and why, so each captured packet ends in exactly one counter and
//! [`Snapshot::unaccounted`] checks the sum: a new way to lose a packet
//! cannot be added without a test noticing.

use crate::packet::Skip;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Default)]
pub struct Stats {
    pub captured: AtomicU64,
    pub inspected: AtomicU64,
    pub empty: AtomicU64,
    pub other: AtomicU64,
    pub fragments: AtomicU64,
    pub unparsed: AtomicU64,
    pub queue_dropped: AtomicU64,
    pub panics: AtomicU64,
    /// Handed to a worker and not finished yet: a level, not a count.
    pub queued: AtomicU64,
    /// From libpcap: lost before this process saw them, so not in `captured`.
    pub kernel_dropped: AtomicU64,
    pub detect_ns: AtomicU64,
    /// Connections followed, those given up early for want of room, those
    /// that began as TLS or SSH, and places where bytes were missing.
    pub flows: AtomicU64,
    pub flows_evicted: AtomicU64,
    pub flows_encrypted: AtomicU64,
    pub flow_gaps: AtomicU64,
    /// Times a worker forgot its connections, because of a panic.
    pub flow_resets: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)] // an older version's health file
pub struct Snapshot {
    pub captured: u64,
    pub inspected: u64,
    pub empty: u64,
    pub other: u64,
    pub fragments: u64,
    pub unparsed: u64,
    pub queue_dropped: u64,
    pub panics: u64,
    pub queued: u64,
    pub kernel_dropped: u64,
    pub avg_detection_time_ms: f64,
    pub flows: u64,
    pub flows_evicted: u64,
    pub flows_encrypted: u64,
    pub flow_gaps: u64,
    pub flow_resets: u64,
}

pub fn add(counter: &AtomicU64) {
    counter.fetch_add(1, Relaxed);
}

impl Stats {
    pub fn skip(&self, why: Skip) {
        add(match why {
            Skip::Empty => &self.empty,
            Skip::Other => &self.other,
            Skip::Fragment => &self.fragments,
            Skip::Unparsed => &self.unparsed,
        });
    }

    pub fn snapshot(&self) -> Snapshot {
        let g = |c: &AtomicU64| c.load(Relaxed);
        let inspected = g(&self.inspected);
        Snapshot {
            captured: g(&self.captured),
            inspected,
            empty: g(&self.empty),
            other: g(&self.other),
            fragments: g(&self.fragments),
            unparsed: g(&self.unparsed),
            queue_dropped: g(&self.queue_dropped),
            panics: g(&self.panics),
            queued: g(&self.queued),
            kernel_dropped: g(&self.kernel_dropped),
            avg_detection_time_ms: g(&self.detect_ns) as f64 / inspected.max(1) as f64 / 1e6,
            flows: g(&self.flows),
            flows_evicted: g(&self.flows_evicted),
            flows_encrypted: g(&self.flows_encrypted),
            flow_gaps: g(&self.flow_gaps),
            flow_resets: g(&self.flow_resets),
        }
    }
}

impl Snapshot {
    /// Packets the sensor should have inspected and did not: it was too
    /// slow, or it failed. This is what raises the NOT INSPECTED warning.
    pub fn lost(&self) -> u64 {
        self.queue_dropped + self.kernel_dropped + self.panics
    }

    /// Captured packets no counter explains. Zero once the queues are empty;
    /// while running, a packet between two counters can show for a moment.
    pub fn unaccounted(&self) -> i64 {
        let explained = self.inspected
            + self.empty
            + self.other
            + self.fragments
            + self.unparsed
            + self.queue_dropped
            + self.panics
            + self.queued;
        self.captured as i64 - explained as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kind_of_loss_counts() {
        let n = Snapshot {
            kernel_dropped: 1,
            queue_dropped: 10,
            panics: 100,
            fragments: 1000,
            ..Default::default()
        };
        assert_eq!(n.lost(), 111);
    }

    #[test]
    fn every_skip_has_its_own_counter_and_the_sum_holds() {
        let s = Stats::default();
        for why in [Skip::Empty, Skip::Other, Skip::Fragment, Skip::Unparsed] {
            add(&s.captured);
            s.skip(why);
        }
        let n = s.snapshot();
        assert_eq!((n.empty, n.other, n.fragments, n.unparsed), (1, 1, 1, 1));
        assert_eq!((n.unaccounted(), n.lost()), (0, 0));
        add(&s.captured);
        assert_eq!(s.snapshot().unaccounted(), 1, "a packet nobody counted");
        add(&s.queue_dropped);
        assert_eq!((s.snapshot().unaccounted(), s.snapshot().lost()), (0, 1));
    }
}

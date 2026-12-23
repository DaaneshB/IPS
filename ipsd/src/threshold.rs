//! Sliding-window block threshold per source address, with bounded state.
//! A port of `Handling.metrics.ThresholdTracker`, including its eviction
//! order, so a spoofed-source spray costs the Rust sensor the same bounded
//! memory and the same detection behaviour as the Python one.
//!
//! Why each piece exists is written up at length in the Python class; the
//! short version: source addresses come off the wire, so the map is capped;
//! eviction sweeps down to 90% of the cap so the hot path stays O(1)
//! amortised; singletons (what a sprayer produces) are evicted before
//! addresses with several hits (what an attacker produces).
//!
//! Time is a parameter (`should_block_at`) so tests can drive the clock.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

pub const SWEEP_INTERVAL: f64 = 30.0;
pub const MAX_TRACKED: usize = 50_000;

struct Entry {
    hits: VecDeque<f64>,
    /// Position in the recency order; larger is more recent.
    seen: u64,
}

struct State {
    entries: HashMap<String, Entry>,
    /// seen -> address, oldest first: the OrderedDict of the Python version.
    order: BTreeMap<u64, String>,
    clock: u64,
    evictions: u64,
    last_sweep: f64,
}

pub struct ThresholdTracker {
    pub count: usize,
    pub window: f64,
    pub max_tracked: usize,
    state: Mutex<State>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ThresholdStats {
    pub tracked_sources: usize,
    pub max_tracked: usize,
    pub evictions: u64,
}

/// Seconds on the monotonic clock. The wall clock can be stepped (NTP at
/// boot), which emptied every window or kept old hits alive.
pub fn now_secs() -> f64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs_f64()
}

impl ThresholdTracker {
    pub fn new(count: usize, window: f64, max_tracked: usize) -> Self {
        Self::new_at(count, window, max_tracked, now_secs())
    }

    pub fn new_at(count: usize, window: f64, max_tracked: usize, now: f64) -> Self {
        ThresholdTracker {
            count,
            window,
            max_tracked,
            state: Mutex::new(State {
                entries: HashMap::new(),
                order: BTreeMap::new(),
                clock: 0,
                evictions: 0,
                last_sweep: now,
            }),
        }
    }

    pub fn should_block(&self, ip: &str) -> bool {
        self.should_block_at(ip, now_secs())
    }

    /// Record a hit from `ip` at `now`; true when it reaches the threshold.
    /// Call once per detection and reuse the answer: it advances the window.
    pub fn should_block_at(&self, ip: &str, now: f64) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.clock += 1;
        let seen = s.clock;
        let reached = {
            let State { entries, order, .. } = &mut *s;
            let entry = match entries.get_mut(ip) {
                Some(e) => {
                    order.remove(&e.seen);
                    e.seen = seen;
                    e
                }
                None => entries.entry(ip.to_string()).or_insert(Entry {
                    hits: VecDeque::new(),
                    seen,
                }),
            };
            order.insert(seen, ip.to_string());
            while entry.hits.front().is_some_and(|t| now - t > self.window) {
                entry.hits.pop_front();
            }
            entry.hits.push_back(now);
            entry.hits.len() >= self.count
        };
        if reached {
            // A blocked address keeps no state.
            if let Some(e) = s.entries.remove(ip) {
                s.order.remove(&e.seen);
            }
        }
        self.sweep_locked(&mut s, now);
        reached
    }

    fn sweep_locked(&self, s: &mut State, now: f64) {
        let over_cap = s.entries.len() > self.max_tracked;
        if !over_cap && now - s.last_sweep < SWEEP_INTERVAL {
            return;
        }
        s.last_sweep = now;
        let low_water = ((self.max_tracked as f64 * 0.9) as usize).max(1);

        let expired: Vec<String> = s
            .order
            .values()
            .filter(|ip| {
                s.entries[*ip]
                    .hits
                    .back()
                    .map_or(true, |t| now - t > self.window)
            })
            .cloned()
            .collect();
        for ip in expired {
            Self::remove(s, &ip);
        }

        if s.entries.len() > self.max_tracked {
            let singletons: Vec<String> = s
                .order
                .values()
                .filter(|ip| s.entries[*ip].hits.len() <= 1)
                .cloned()
                .collect();
            for ip in singletons {
                if s.entries.len() <= low_water {
                    break;
                }
                Self::remove(s, &ip);
                s.evictions += 1;
            }
        }
        while s.entries.len() > low_water {
            let (_, ip) = s.order.pop_first().expect("order mirrors entries");
            s.entries.remove(&ip);
            s.evictions += 1;
        }
    }

    fn remove(s: &mut State, ip: &str) {
        if let Some(e) = s.entries.remove(ip) {
            s.order.remove(&e.seen);
        }
    }

    pub fn stats(&self) -> ThresholdStats {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        ThresholdStats {
            tracked_sources: s.entries.len(),
            max_tracked: self.max_tracked,
            evictions: s.evictions,
        }
    }

    pub fn is_tracked(&self, ip: &str) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .contains_key(ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clock_starts_with_the_process() {
        // Not the wall clock, which would say 1.8 billion and can be stepped.
        let a = now_secs();
        assert!((0.0..3600.0).contains(&a));
        assert!(now_secs() >= a);
    }

    #[test]
    fn blocks_at_the_count_within_the_window() {
        let t = ThresholdTracker::new_at(3, 60.0, 100, 0.0);
        assert!(!t.should_block_at("192.0.2.1", 1.0));
        assert!(!t.should_block_at("192.0.2.1", 2.0));
        assert!(t.should_block_at("192.0.2.1", 3.0));
        assert!(
            !t.is_tracked("192.0.2.1"),
            "a blocked source keeps no state"
        );
    }

    #[test]
    fn old_hits_fall_out_of_the_window() {
        let t = ThresholdTracker::new_at(3, 10.0, 100, 0.0);
        t.should_block_at("192.0.2.1", 0.0);
        t.should_block_at("192.0.2.1", 1.0);
        assert!(!t.should_block_at("192.0.2.1", 20.0));
        assert!(!t.should_block_at("192.0.2.1", 21.0));
        assert!(t.should_block_at("192.0.2.1", 22.0));
    }

    #[test]
    fn the_cap_holds_under_a_spray_and_spares_the_attacker() {
        let t = ThresholdTracker::new_at(5, 60.0, 1000, 0.0);
        // The attacker has three hits; then a spray of single-hit sources.
        for i in 0..3 {
            t.should_block_at("203.0.113.66", i as f64 * 0.001);
        }
        for i in 0..20_000u32 {
            let ip = format!("198.51.{}.{}", (i >> 8) & 0xff, i & 0xff);
            t.should_block_at(&ip, 1.0 + i as f64 * 1e-6);
            assert!(t.stats().tracked_sources <= 1000);
        }
        assert!(
            t.is_tracked("203.0.113.66"),
            "the attacker was evicted by the spray"
        );
        assert!(t.stats().evictions > 0);
        // And its next two hits still block it.
        t.should_block_at("203.0.113.66", 2.0);
        assert!(t.should_block_at("203.0.113.66", 2.1));
    }

    #[test]
    fn expired_entries_are_reclaimed_on_the_timed_sweep() {
        let t = ThresholdTracker::new_at(5, 10.0, 1000, 0.0);
        for i in 0..50 {
            t.should_block_at(&format!("192.0.2.{i}"), 1.0);
        }
        assert_eq!(t.stats().tracked_sources, 50);
        t.should_block_at("198.51.100.1", 1.0 + SWEEP_INTERVAL + 1.0);
        assert_eq!(t.stats().tracked_sources, 1);
        assert_eq!(t.stats().evictions, 0, "expiry is not eviction");
    }
}

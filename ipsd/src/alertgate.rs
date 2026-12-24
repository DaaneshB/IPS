//! How many ALERT lines the log takes. One spoofable UDP sender could write
//! 16 MB of them a second and fill the disk, which ends the recording for
//! everyone.
//!
//! Per source, port and set of rules, the first BURST lines are written as
//! they happen (the SIEM's "Brute Force Indicator" needs 8 in 60 seconds),
//! then one line a minute says how many more there were. A different set of
//! rules from the same source is a different key, so it is news.
//!
//! Three lanes, each with its own lines per second and its own memory, by how
//! sure the source is ([`Trust`]). A flood of forged packets fills the lane of
//! its own kind, and the lines of a real attacker still come out. What is
//! missing is counted in `untold`, and the health line warns.
//!
//! Only log lines are limited. The block threshold counts every hit.

use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const BURST: u32 = 10;
pub const EVERY: Duration = Duration::from_secs(60);
/// Lines a second for each lane: hits as they happen, and the lines about
/// folded ones. Kept apart, or a flood would use up the second kind's share.
/// The three lanes together: 300.
pub const HITS_PER_SECOND: u32 = 60;
pub const REPEATS_PER_SECOND: u32 = 40;
/// Keys a lane remembers. One line each a minute fits in REPEATS_PER_SECOND.
pub const MAX_KEYS: usize = 2048;
/// Keys one source may have before the rest share one. A client that mixes
/// attacks at random could otherwise take the whole table.
pub const MAX_KEYS_PER_SOURCE: usize = 32;

/// How sure it is that the packet came from the address it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// UDP, or TCP without ACK: anyone can write any address.
    None,
    /// TCP with ACK set, but no handshake was seen: forged, or a connection
    /// older than ipsd.
    Ack,
    /// It completed a handshake with this host (`flows`).
    Handshake,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    src: String,
    /// None: the shared key of a source with too many others.
    what: Option<(u16, Vec<usize>)>,
}

struct Seen {
    since: Instant,
    written: u32,
    folded: u64,
    /// The latest hit, for the line about the folded ones.
    port: u16,
    rules: Vec<usize>,
}

/// Hits that were folded, for one line in the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repeats {
    pub src: String,
    pub port: u16,
    /// Indexes into the rule list, in match order.
    pub rules: Vec<usize>,
    pub count: u64,
    /// Not all of them were for these rules and this port.
    pub mixed: bool,
}

struct Budget {
    per_second: u32,
    second: Instant,
    used: u32,
}

impl Budget {
    fn spend(&mut self, now: Instant) -> bool {
        if now.duration_since(self.second) >= Duration::from_secs(1) {
            (self.second, self.used) = (now, 0);
        }
        let ok = self.used < self.per_second;
        self.used += u32::from(ok);
        ok
    }
}

struct Lane {
    keys: HashMap<Key, Seen>,
    per_source: HashMap<String, usize>,
    hits: Budget,
    repeats: Budget,
}

pub struct AlertGate {
    lanes: [Lane; 3],
    /// Hits with a line of their own.
    pub written: u64,
    pub repeat_lines: u64,
    /// Hits not written on their own; a later line carries their number.
    pub folded: u64,
    /// Hits no line will ever mention: over the limit, and no room to
    /// remember them. Only the health line counts them.
    pub untold: u64,
}

impl Lane {
    fn new(now: Instant) -> Self {
        let budget = |per_second| Budget {
            per_second,
            second: now,
            used: 0,
        };
        Lane {
            keys: HashMap::new(),
            per_source: HashMap::new(),
            hits: budget(HITS_PER_SECOND),
            repeats: budget(REPEATS_PER_SECOND),
        }
    }

    /// The entry for this hit; None when there is no room to remember it.
    fn entry(&mut self, src: &str, port: u16, rules: &[usize], now: Instant) -> Option<&mut Seen> {
        let mut sorted = rules.to_vec();
        sorted.sort_unstable();
        let mut key = Key {
            src: src.to_string(),
            what: Some((port, sorted)),
        };
        if !self.keys.contains_key(&key) {
            if self.per_source.get(src).copied().unwrap_or(0) >= MAX_KEYS_PER_SOURCE {
                key.what = None;
            }
            if !self.keys.contains_key(&key) {
                if self.keys.len() >= MAX_KEYS {
                    return None;
                }
                *self.per_source.entry(src.to_string()).or_default() += 1;
            }
        }
        Some(self.keys.entry(key).or_insert_with(|| Seen {
            since: now,
            written: 0,
            folded: 0,
            port,
            rules: rules.to_vec(),
        }))
    }

    fn forget(&mut self, key: &Key) {
        self.keys.remove(key);
        if let Some(n) = self.per_source.get_mut(&key.src) {
            *n -= 1;
            if *n == 0 {
                self.per_source.remove(&key.src);
            }
        }
    }

    fn flush(&mut self, now: Instant, all: bool) -> Vec<Repeats> {
        let mut due: Vec<(Instant, u64, Key)> = self
            .keys
            .iter()
            .filter(|(_, s)| all || now.duration_since(s.since) >= EVERY)
            .map(|(k, s)| (s.since, s.folded, k.clone()))
            .collect();
        // Oldest first: when the limit cuts the list, the rest wait their turn.
        due.sort_by_key(|(since, _, _)| *since);
        let mut out = Vec::new();
        for (_, folded, key) in due {
            if folded == 0 {
                self.forget(&key); // quiet for a while: the next hit is news again
            } else if all || self.repeats.spend(now) {
                let s = self.keys.get_mut(&key).expect("listed above");
                out.push(Repeats {
                    src: key.src,
                    port: s.port,
                    rules: s.rules.clone(),
                    count: s.folded,
                    mixed: key.what.is_none(),
                });
                // Still active, so it stays folded: one line a minute from here.
                (s.since, s.written, s.folded) = (now, BURST, 0);
            }
        }
        out
    }
}

impl AlertGate {
    pub fn new(now: Instant) -> Self {
        AlertGate {
            lanes: [Lane::new(now), Lane::new(now), Lane::new(now)],
            written: 0,
            repeat_lines: 0,
            folded: 0,
            untold: 0,
        }
    }

    /// True: write this hit's own line. False: it is counted here.
    pub fn check(
        &mut self,
        src: &str,
        port: u16,
        rules: &[usize],
        trust: Trust,
        now: Instant,
    ) -> bool {
        let lane = &mut self.lanes[trust as usize];
        let seen = lane.entry(src, port, rules, now);
        let fresh = seen.map_or(true, |s| s.written < BURST);
        let write = fresh && lane.hits.spend(now);
        match (write, lane.entry(src, port, rules, now)) {
            (true, seen) => {
                self.written += 1;
                if let Some(s) = seen {
                    s.written += 1;
                }
            }
            (false, Some(s)) => {
                self.folded += 1;
                s.folded += 1;
                (s.port, s.rules) = (port, rules.to_vec());
            }
            (false, None) => self.untold += 1,
        }
        write
    }

    /// The lines that are due. Call about once a second, and with `all` at
    /// shutdown so the last minute's numbers are not lost.
    pub fn flush(&mut self, now: Instant, all: bool) -> Vec<Repeats> {
        let out: Vec<Repeats> = self
            .lanes
            .iter_mut()
            .rev() // the surest first
            .flat_map(|l| l.flush(now, all))
            .collect();
        self.repeat_lines += out.len() as u64;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    fn hits(g: &mut AlertGate, src: &str, rule: usize, n: usize, t: Instant) -> usize {
        (0..n)
            .filter(|_| g.check(src, 80, &[rule], Trust::None, t))
            .count()
    }

    #[test]
    fn a_burst_then_one_line_a_minute_then_news_again() {
        let t = Instant::now();
        let mut g = AlertGate::new(t);
        assert_eq!(hits(&mut g, "192.0.2.9", 1, 1000, t), 10);
        assert_eq!(
            hits(&mut g, "192.0.2.9", 2, 1, t),
            1,
            "another rule is news"
        );
        assert!(g.flush(t + 59 * S, false).is_empty());
        let lines = g.flush(t + 60 * S, false);
        assert_eq!(lines.len(), 1);
        assert_eq!((lines[0].count, &lines[0].rules), (990, &vec![1]));
        assert_eq!(
            hits(&mut g, "192.0.2.9", 1, 5, t + 61 * S),
            0,
            "still going"
        );
        assert_eq!(g.flush(t + 120 * S, false)[0].count, 5);
        assert!(g.flush(t + 180 * S, false).is_empty());
        assert_eq!(
            hits(&mut g, "192.0.2.9", 1, 5, t + 181 * S),
            5,
            "it had stopped"
        );
    }

    #[test]
    fn a_long_spray_of_forged_sources_starves_nobody() {
        starved(Trust::None, Trust::Ack);
        starved(Trust::Ack, Trust::Handshake);
    }

    fn starved(forged: Trust, real: Trust) {
        let t = Instant::now();
        let mut g = AlertGate::new(t);
        let (mut told, mut lines) = (0, 0);
        for ms in 0..300_000u32 {
            let now = t + Duration::from_millis(ms.into());
            let wrote = g.check(&format!("spray{ms}"), 80, &[1], forged, now);
            told += u64::from(wrote);
            if ms % 1000 == 500 {
                // Late in the second, when the spray has used its share.
                let wrote = g.check("203.0.113.66", 80, &[2], real, now);
                assert!(wrote || ms >= 10_000, "at {ms}");
                lines += u64::from(wrote);
                for r in g.flush(now, false) {
                    told += r.count;
                    lines += u64::from(r.src == "203.0.113.66");
                }
            }
        }
        assert!(lines >= 10 + 3, "a proven source keeps its lines: {lines}");
        assert!(
            told > 300 * 60,
            "lines about folded hits come out as well: {told}"
        );
        assert!(g.lanes[forged as usize].keys.len() <= MAX_KEYS);
        // One a second was real; every hit is written, folded or untold.
        assert!(g.untold > 0);
        g.flush(t + 1000 * S, true);
        g.flush(t + 2000 * S, false);
        for l in &g.lanes {
            assert!(l.keys.is_empty() && l.per_source.is_empty(), "memory leak");
        }
    }

    #[test]
    fn one_source_cannot_take_the_table() {
        let t = Instant::now();
        let mut g = AlertGate::new(t);
        for n in 0..5000 {
            g.check("192.0.2.9", 80, &[n, n + 1], Trust::Ack, t);
        }
        assert_eq!(g.lanes[1].keys.len(), MAX_KEYS_PER_SOURCE + 1);
        assert_eq!((g.written + g.folded, g.untold), (5000, 0));
        // The same rules in another order are the same thing.
        assert_eq!(
            hits(&mut g, "192.0.2.8", 1, 1, t)
                + usize::from(g.check("a", 1, &[1, 2], Trust::None, t)),
            2
        );
        let before = g.lanes[0].keys.len();
        g.check("a", 1, &[2, 1], Trust::None, t);
        assert_eq!(g.lanes[0].keys.len(), before);
        assert!(g.flush(t, true).iter().any(|r| r.mixed && r.count > 4000));
    }
}

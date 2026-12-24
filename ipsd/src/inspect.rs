//! One worker's detection: the search of every packet, plus what following
//! the connection adds to it. The first is never skipped, so nothing a
//! sender does to the connection table can hide what a packet shows alone.
//!
//! One packet gives at most one finding for its connection, whatever it
//! completes: it is one tick of the block threshold.

use crate::flows::{Caps, FlowKey, FlowTable, Joint, Opening};
use crate::matcher::{Matcher, Scratch};
use crate::normalize::decode_ignore;
use crate::packet::{Extracted, Packet};
use crate::stats::Stats;
use std::time::Instant;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Finding {
    /// Rule indexes, in the order the search gives them.
    pub hits: Vec<usize>,
    /// The bytes that matched only side by side.
    pub joined: Option<Vec<u8>>,
    /// The source completed a handshake with this host.
    pub proven: bool,
    /// The packet alone matched as well.
    pub alone: bool,
}

impl Finding {
    /// As the alert and the SIEM message want it.
    pub fn item_of(&self, p: &Packet<'_>) -> Extracted {
        let mut item = Extracted::from(*p);
        if let Some(joined) = &self.joined {
            let own = std::mem::replace(&mut item.payload, decode_ignore(joined));
            if self.alone {
                item.payload.push('\n');
                item.payload.push_str(&own);
            }
        }
        item
    }

    /// The same for a connection that is over. Only segments with an ACK are
    /// followed, so it may be blocked if its source is real.
    pub fn item(&self, key: &FlowKey) -> Extracted {
        Extracted {
            payload: decode_ignore(self.joined.as_deref().unwrap_or_default()),
            src_ip: key.src.to_string(),
            dst_ip: key.dst.to_string(),
            src_port: key.src_port,
            dst_port: key.dst_port,
            blockable: true,
        }
    }
}

pub struct Inspector {
    table: FlowTable,
    sc: Scratch,
}

/// A byte of a pattern takes up to this many on the wire: the Kelvin sign is
/// a k, and is sent as "%E2%84%AA".
const ENCODED: usize = 9;

impl Inspector {
    pub fn new(matcher: &Matcher, caps: Caps) -> Self {
        Inspector {
            table: FlowTable::new(caps, matcher.longest * ENCODED),
            sc: Scratch::default(),
        }
    }

    /// `opening`: the packet completes a handshake (`flows::Handshakes`).
    pub fn packet(
        &mut self,
        m: &Matcher,
        p: &Packet<'_>,
        opening: Option<Opening>,
        now: Instant,
        stats: &Stats,
    ) -> Finding {
        let mut f = Finding::default();
        if !p.payload.is_empty() {
            m.scan(p.payload, p.dst_port, &mut self.sc);
            f.hits.extend(self.sc.found.iter().map(|&(_, _, i)| i));
            f.alone = !f.hits.is_empty();
        }
        let Some(tcp) = p.tcp.filter(|t| !t.syn_ack) else {
            return f;
        };
        let segment = (tcp.seq, p.payload);
        let pushed = (self.table).push(p.into(), segment, opening, now, stats);
        f.proven = pushed.proven;
        search(m, &mut self.sc, p.dst_port, pushed.joints, &mut f);
        // It may have ended its own connection's earlier life: still one packet.
        let key = p.into();
        for i in (0..self.table.finished.len()).rev() {
            if self.table.finished[i].key == key {
                let old = self.table.finished.swap_remove(i);
                search(m, &mut self.sc, p.dst_port, old.joints, &mut f);
            }
        }
        f
    }

    /// Give up one connection that has been idle, for `finished` to search.
    /// To be repeated about once a second until it says that there is none.
    pub fn expire(&mut self, now: Instant, stats: &Stats) -> bool {
        self.table.expire(now, stats)
    }

    /// What connections that are no longer followed still held.
    pub fn finished(&mut self, m: &Matcher) -> Vec<(FlowKey, Finding)> {
        let mut out = Vec::new();
        for done in std::mem::take(&mut self.table.finished) {
            let mut f = Finding {
                proven: done.proven,
                ..Default::default()
            };
            let port = done.key.dst_port;
            search(m, &mut self.sc, port, done.joints, &mut f);
            if !f.hits.is_empty() {
                out.push((done.key, f));
            }
        }
        out
    }
}

/// Add the rules that match only now that the bytes are side by side.
fn search(m: &Matcher, sc: &mut Scratch, port: u16, joints: Vec<Joint>, f: &mut Finding) {
    for j in joints {
        let mut new = m.over_cuts(&j.bytes, &j.cuts, port, sc);
        new.retain(|i| !f.hits.contains(i));
        if !new.is_empty() {
            f.hits.extend(new);
            let joined = f.joined.get_or_insert_with(Vec::new);
            if !joined.is_empty() {
                joined.push(b'\n');
            }
            joined.extend(j.bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::CAPS;
    use crate::packet::Tcp;
    use crate::rules::load_rules;
    use std::path::Path;

    const Q: &[u8] = b"GET /?q=1+union+select+1 HTTP/1.1\r\nHost: a\r\n\r\n";
    const START: u32 = u32::MAX - 20; // so that the numbers wrap in every test

    struct T {
        m: Matcher,
        i: Inspector,
        now: Instant,
        st: Stats,
        events: Vec<Vec<String>>,
    }

    fn new() -> T {
        let rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../Configurations/rules.json");
        let m = Matcher::new(load_rules(&rules).unwrap(), true).unwrap();
        T {
            i: Inspector::new(&m, CAPS),
            m,
            now: Instant::now(),
            st: Stats::default(),
            events: vec![],
        }
    }

    /// The same, with the handshake seen.
    fn opened() -> T {
        let mut t = new();
        t.packet(0, b"", true);
        t
    }

    impl T {
        fn note(&mut self, f: Finding) {
            if !f.hits.is_empty() {
                let name = |i: &usize| self.m.rules()[*i].pattern.clone();
                self.events.push(f.hits.iter().map(name).collect());
            }
        }
        fn packet(&mut self, at: u32, payload: &[u8], opening: bool) -> &mut T {
            let p = Packet {
                src: [192, 0, 2, 9].into(),
                dst: [192, 0, 2, 1].into(),
                src_port: 4000,
                dst_port: 80,
                blockable: true,
                tcp: Some(Tcp {
                    seq: START.wrapping_add(at),
                    ack: 1,
                    syn_ack: false,
                }),
                payload,
            };
            let start = START;
            let o = opening.then_some(Opening {
                start,
                proven: true,
            });
            let f = self.i.packet(&self.m, &p, o, self.now, &self.st);
            self.note(f);
            self
        }
        /// Bytes at this place in the stream.
        fn d(&mut self, at: usize, b: &[u8]) -> &mut T {
            self.packet(at as u32, b, false)
        }
        fn done(&mut self) -> usize {
            while self.i.expire(self.now + CAPS.idle, &self.st) {}
            for (_, f) in self.i.finished(&self.m) {
                self.note(f);
            }
            self.events.len()
        }
    }

    #[test]
    fn a_split_attack_is_one_event_and_so_is_a_whole_one() {
        let whole = {
            let mut t = opened();
            assert_eq!(t.d(0, Q).done(), 1);
            t.events
        };
        for k in 1..Q.len() {
            let mut t = opened();
            t.d(0, &Q[..k]).d(k, &Q[k..]);
            assert_eq!(t.done(), 1, "cut at {k}: {:?}", t.events);
            assert_eq!(t.events, whole, "cut at {k}");
            let mut t = opened();
            t.d(k, &Q[k..]).d(0, &Q[..k]);
            assert_eq!(t.done(), 1, "reversed at {k}: {:?}", t.events);
        }
        assert_eq!(
            opened().d(0, &Q.repeat(5)).done(),
            1,
            "one packet, one event"
        );
        let mut t = opened();
        for (i, c) in b"login\r\nx;id then a user types more text here ok"
            .iter()
            .enumerate()
        {
            t.d(i, &[*c]);
        }
        assert_eq!(t.done(), 1, "one key per packet: {:?}", t.events);
    }

    #[test]
    fn every_split_attack_counts() {
        for pad in [0, 100, 300] {
            let r = [&Q[..Q.len() - 2], b"X: ", &vec![b'a'; pad], b"\r\n\r\n"].concat();
            for cut in [10, 14, 18] {
                let mut t = opened();
                t.d(0, &r); // whole first
                for n in 1..20 {
                    t.d(n * r.len(), &r[..cut]).d(n * r.len() + cut, &r[cut..]);
                }
                assert_eq!(t.done(), 20, "{pad} {cut}");
            }
        }
        // The old hit is seen a second time, decoded, once an escape follows.
        let mut t = opened();
        t.d(0, b"x;id ")
            .d(5, b"%2")
            .d(7, b"0y+z")
            .d(11, b"q=1 union")
            .d(20, b" select");
        assert_eq!(t.done(), 2, "{:?}", t.events);
    }

    #[test]
    fn a_stray_first_packet_does_not_switch_joining_off() {
        for stray in [1 << 30, 20_000, u32::MAX - 5] {
            let mut t = opened();
            t.i = Inspector::new(&t.m, CAPS);
            t.packet(stray, b"", true).packet(0, b"q=1 union", true);
            t.packet(9, b" select 1", true);
            assert_eq!(t.events.len(), 1, "{stray}");
        }
        // More lost than is followed: from there on again, after a silence.
        let mut t = opened();
        t.d(0, b"a");
        t.now += CAPS.idle / 2;
        t.d(1 << 22, b"b");
        t.now += CAPS.idle / 2;
        while t.i.expire(t.now, &t.st) {}
        t.d(1 << 23, b"q=1 union").d((1 << 23) + 9, b" select 1");
        assert_eq!(t.done(), 1);
        // One that names a new start, but is far from it.
        let mut t = opened();
        t.d(0, b"q=1 union");
        let p = Packet {
            src: [192, 0, 2, 9].into(),
            dst: [192, 0, 2, 1].into(),
            src_port: 4000,
            dst_port: 80,
            blockable: true,
            tcp: Some(Tcp {
                seq: START.wrapping_add(1 << 30),
                ack: 1,
                syn_ack: false,
            }),
            payload: b"",
        };
        let o = Some(Opening {
            start: START.wrapping_add(1 << 29),
            proven: true,
        });
        t.i.packet(&t.m, &p, o, t.now, &t.st);
        assert_eq!(t.d(9, b" select 1").done(), 1);
    }

    #[test]
    fn a_long_pattern_is_found_with_every_byte_escaped() {
        let m = new().m;
        let rules = m.rules().iter().filter(|r| r.ports.contains(&80));
        let long = rules.max_by_key(|r| r.pattern.len()).unwrap();
        let wire: String = (long.pattern.bytes().map(|b| format!("%{b:02x}"))).collect();
        for k in 1..wire.len() {
            let mut t = opened();
            t.d(0, &wire.as_bytes()[..k]).d(k, &wire.as_bytes()[k..]);
            assert_eq!(t.done(), 1, "{wire} at {k}");
        }
    }

    #[test]
    fn the_evidence_shows_every_joint() {
        let mut t = opened();
        t.d(0, b"q=1 union").d(21, b"whoami");
        let p = Packet {
            src: [192, 0, 2, 9].into(),
            dst: [192, 0, 2, 1].into(),
            src_port: 4000,
            dst_port: 80,
            blockable: true,
            tcp: Some(Tcp {
                seq: START.wrapping_add(9),
                ack: 1,
                syn_ack: false,
            }),
            payload: b" select 1 &&",
        };
        let f = t.i.packet(&t.m, &p, None, t.now, &t.st);
        let text = f.item_of(&p).payload;
        assert!(
            text.contains("union select") && text.contains("&&whoami"),
            "{text}"
        );
    }

    #[test]
    fn a_hole_in_a_chunked_body_starts_afresh() {
        let head = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        let with = |b: &[u8]| [head, b].concat();
        let mut t = opened();
        t.d(0, &with(b"9\r\nq=1 union"));
        t.d(500, &with(b"9\r\n select 1\r\n"));
        assert_eq!(t.done(), 0, "not one body: {:?}", t.events);
        let mut t = opened();
        t.d(0, &with(b"ffff\r\na"));
        t.d(500, &with(b"9\r\nq=1 union\r\n9\r\n select 1\r\n"));
        assert_eq!(t.done(), 1, "a new request");
    }

    #[test]
    fn a_packet_that_replaces_its_own_connection_is_one_event() {
        let mut t = opened();
        t.d(10, b"q=1 union").d(19, b" select 1");
        let start = START.wrapping_add(5000);
        let p = Packet {
            src: [192, 0, 2, 9].into(),
            dst: [192, 0, 2, 1].into(),
            src_port: 4000,
            dst_port: 80,
            blockable: true,
            tcp: Some(Tcp {
                seq: start,
                ack: 1,
                syn_ack: false,
            }),
            payload: b"x;id y",
        };
        let o = Some(Opening {
            start,
            proven: true,
        });
        let f = t.i.packet(&t.m, &p, o, t.now, &t.st);
        assert_eq!(f.hits.len(), 2);
        assert!(
            f.item_of(&p).payload.contains("union select")
                && f.item_of(&p).payload.contains("x;id y")
        );
        assert!(t.i.finished(&t.m).is_empty());
    }

    #[test]
    fn a_chunked_body_is_read_without_its_sizes() {
        let r = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
                  6\r\nq=1 un\r\n6\r\nion se\r\n6\r\nlect 1\r\n0\r\n\r\n";
        assert_eq!(opened().d(0, r).done(), 1, "whole");
        for k in 1..r.len() {
            let mut t = opened();
            t.d(0, &r[..k]).d(k, &r[k..]);
            assert_eq!(t.done(), 1, "cut at {k}");
        }
    }

    #[test]
    fn nothing_done_to_the_connection_hides_a_whole_attack() {
        let ok = b"GET /a HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n";
        let mut t = opened();
        let mut at = 0;
        while at < 70_000 {
            t.d(at, ok);
            at += ok.len();
        }
        assert_eq!(t.d(at, Q).done(), 1, "late in a long connection");
        assert_eq!(
            opened().d(0, &[b'x'; 47]).d(0, Q).done(),
            1,
            "other bytes first"
        );
        assert_eq!(opened().d(2_000_000, Q).done(), 1, "a large hole");
        assert_eq!(new().d(0, Q).done(), 1, "no handshake seen");
        for first in [&b"SSH-\r\n"[..], b"\x16\x03\r\n"] {
            let b = [first, b"q=1 union select 1\r\n"].concat();
            assert_eq!(opened().d(0, &b).done(), 1, "a false banner");
            let cut = first.len() + 8;
            assert_eq!(
                opened().d(0, &b[..cut]).d(cut, &b[cut..]).done(),
                1,
                "and cut"
            );
        }
    }

    #[test]
    fn nothing_is_joined_across_a_hole_and_what_waits_behind_one_is_read() {
        assert_eq!(opened().d(0, b"UNION").d(16, b" SELECT 1").done(), 0);
        let mut t = opened();
        t.d(10, b"UNION").d(15, b" SELECT 1");
        assert_eq!((t.events.len(), t.done()), (0, 1));
        assert_eq!(t.st.snapshot().flow_gaps, 1);
        assert_eq!(opened().d(10, Q).done(), 1, "reported once, on arrival");
    }

    #[test]
    fn a_connection_picked_up_in_the_middle_is_followed_from_there() {
        assert_eq!(new().d(500, b"q=1 union").d(509, b" select 1").done(), 1);
        // A stray packet first, then the real place in the number space.
        let mut t = new();
        t.d(1 << 30, b"x").d(500, b"q=1 union").d(509, b" select 1");
        assert_eq!(t.done(), 1);
    }

    /// Nonsense of every kind: no panic, the limits hold, and what a packet
    /// shows alone is always reported.
    #[test]
    fn random_segments_never_break_it_or_blind_it() {
        let caps = Caps {
            flows: 50,
            bytes: 64 * 1024,
            idle: CAPS.idle,
        };
        let mut t = new();
        t.i = Inspector::new(&t.m, caps);
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let pieces: [&[u8]; 9] = [
            Q,
            b"union",
            b" select",
            b"\r\n\r\n",
            b"Transfer-Encoding: chunked\r\n\r\n",
            b"5\r\n",
            b"%75ni",
            b"\xc5\xbf",
            b"SSH-2.0-",
        ];
        let rounds = if cfg!(debug_assertions) {
            200_000
        } else {
            5_000_000
        };
        for n in 0..rounds {
            let mut data = Vec::new();
            for _ in 0..next(4) {
                data.extend_from_slice(pieces[next(pieces.len())]);
            }
            data.resize(
                data.len() + if next(50) == 0 { next(3000) } else { 0 },
                b'x',
            );
            let seq = [next(200) as u32, next(100_000) as u32, next(1 << 32) as u32][next(3)];
            let p = Packet {
                src: [198, 51, 100, next(200) as u8].into(),
                dst: [192, 0, 2, 1].into(),
                src_port: 4000,
                dst_port: 80,
                blockable: true,
                tcp: (next(20) > 0).then_some(Tcp {
                    seq,
                    ack: 1,
                    syn_ack: next(20) == 0,
                }),
                payload: &data,
            };
            let start = seq.wrapping_sub(next(300) as u32);
            let o = (next(10) == 0).then_some(Opening {
                start,
                proven: true,
            });
            t.m.scan(&data, 80, &mut t.i.sc);
            let alone: Vec<usize> = t.i.sc.found.iter().map(|f| f.2).collect();
            let f = t.i.packet(&t.m, &p, o, t.now, &t.st);
            assert_eq!(f.hits[..alone.len()], alone[..]);
            assert!(t.i.table.len() <= caps.flows && t.i.table.bytes() <= caps.bytes);
            if n % 1000 == 0 {
                t.now += CAPS.idle / 10;
                while t.i.expire(t.now, &t.st) {}
                t.i.finished(&t.m);
            }
        }
        t.now += CAPS.idle;
        while t.i.expire(t.now, &t.st) {}
        assert_eq!((t.i.table.len(), t.i.table.bytes()), (0, 0));
    }
}

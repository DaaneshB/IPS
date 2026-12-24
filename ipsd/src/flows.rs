//! Which connections are being followed, and what each has sent so far.
//!
//! [`Handshakes`] sees the host's own SYN-ACKs. Only a client that received
//! one can send back its number, so the packet that does proves that its
//! source is real: the same proof the kernel asks for, and one that no later
//! reset takes away. [`FlowTable`] is one worker's connections, bounded by
//! number, bytes and time.
//!
//! A SYN or a FIN changes nothing here: anyone can send one that the server
//! ignores. A connection ends when it is silent, or when a new handshake
//! completes on its ports.

use crate::http1::Chunked;
use crate::packet::Packet;
use crate::stats::{add, Stats};
use crate::stream::{Piece, Stream};
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap};
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
}

impl From<&Packet<'_>> for FlowKey {
    fn from(p: &Packet<'_>) -> Self {
        FlowKey {
            src: p.src,
            dst: p.dst,
            src_port: p.src_port,
            dst_port: p.dst_port,
        }
    }
}

impl FlowKey {
    fn reversed(self) -> Self {
        FlowKey {
            src: self.dst,
            dst: self.src,
            src_port: self.dst_port,
            dst_port: self.src_port,
        }
    }
}

/// A client answered the host's SYN-ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opening {
    /// Sequence number of the client's first byte.
    pub start: u32,
    /// The SYN-ACK is known to have come from this host.
    pub proven: bool,
}

#[derive(Clone, Copy, Default)]
struct Slot {
    /// Whose handshake it is; 0 for nobody's.
    tag: u32,
    start: u32,
    /// What the client must acknowledge.
    expect: u32,
    proven: bool,
}

const SLOTS: usize = 1 << 16;

/// The latest handshakes, in a table of fixed size: a flood of SYNs costs no
/// memory, and a handshake it pushes out is one conntrack is asked about.
pub struct Handshakes {
    slots: Vec<Slot>,
    /// Random per process, so nobody can aim at a slot.
    hasher: RandomState,
}

impl Default for Handshakes {
    fn default() -> Self {
        Handshakes {
            slots: vec![Slot::default(); SLOTS],
            hasher: RandomState::new(),
        }
    }
}

impl Handshakes {
    fn place(&self, key: FlowKey) -> (usize, u32) {
        let h = self.hasher.hash_one(key);
        (h as usize % SLOTS, (h >> 32) as u32 | 1)
    }

    /// Every TCP packet with an ACK, in capture order. `ours`: this host
    /// sent it.
    pub fn note(&mut self, p: &Packet<'_>, ours: bool) -> Option<Opening> {
        let tcp = p.tcp?;
        let key = FlowKey::from(p);
        if tcp.syn_ack {
            let (i, tag) = self.place(key.reversed());
            let (old, expect) = (self.slots[i], tcp.seq.wrapping_add(1));
            // Two different answers to one SYN: one of them is not the
            // kernel's (or both are SYN cookies). Believe neither, for good.
            let again = old.tag == tag && old.start == tcp.ack;
            self.slots[i] = Slot {
                tag,
                start: tcp.ack,
                expect,
                proven: ours && (!again || old.proven && old.expect == expect),
            };
            return None;
        }
        let (i, tag) = self.place(key);
        let s = self.slots[i];
        (s.tag == tag && s.expect == tcp.ack).then_some(Opening {
            start: s.start,
            proven: s.proven,
        })
    }
}

/// Bytes from more than one segment or chunk. A search of single packets
/// has not seen them side by side.
#[derive(Debug, PartialEq, Eq)]
pub struct Joint {
    pub bytes: Vec<u8>,
    /// Where one part ends and the next begins.
    pub cuts: Vec<usize>,
}

/// A connection that is no longer followed, and what it still held.
pub struct Finished {
    pub key: FlowKey,
    pub joints: Vec<Joint>,
    pub proven: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct Caps {
    pub flows: usize,
    pub bytes: usize,
    pub idle: Duration,
}

/// The whole process's limits, shared out over the workers.
pub const CAPS: Caps = Caps {
    flows: 20_000,
    bytes: 32 << 20,
    idle: Duration::from_secs(30),
};

/// Least recently used first, and connections nobody proved before all
/// others: a flood of forged packets pushes out its own kind.
type Order = (bool, u64);

struct Entry {
    stream: Stream,
    /// As the handshake gave it; None when the start was not seen.
    start: Option<u32>,
    proven: bool,
    fresh: bool,
    /// The end of the stream so far, and of the chunked body in it.
    tail: Vec<u8>,
    body_tail: Vec<u8>,
    http: Chunked,
    last: Instant,
    order: Order,
    held: usize,
}

impl Entry {
    /// From the start of the stream if that is known, else from here.
    fn new(seq: u32, known: Option<Opening>, now: Instant) -> Self {
        Entry {
            stream: Stream::new(known.map_or(seq, |o| o.start)),
            start: known.map(|o| o.start),
            proven: known.is_some_and(|o| o.proven),
            fresh: true,
            tail: Vec::new(),
            body_tail: Vec::new(),
            http: Chunked::default(),
            last: now,
            order: (false, 0),
            held: 0,
        }
    }

    fn holding(&self) -> usize {
        self.stream.held() + self.tail.capacity() + self.body_tail.capacity() + self.http.held()
    }

    /// What must be searched because of these pieces.
    fn read(&mut self, pieces: Vec<Piece<'_>>, overlap: usize, stats: &Stats) -> Vec<Joint> {
        let mut joints = Vec::new();
        for p in pieces {
            if p.gap {
                add(&stats.flow_gaps);
                self.tail.clear();
                self.body_tail.clear();
                self.http = Chunked::default();
            }
            if std::mem::take(&mut self.fresh)
                && (p.data.starts_with(b"SSH-") || p.data.starts_with(&[0x16, 3]))
            {
                add(&stats.flows_encrypted);
            }
            // Every segment has been searched alone. What is new reaches back
            // into the bytes before it.
            let near = &p.data[..p.data.len().min(overlap)];
            joints.extend(joint(&self.tail, near, &[0]));
            carry(&mut self.tail, &p.data, overlap);
            let (mut body, mut cuts) = (Vec::new(), Vec::new());
            self.http.push(&p.data, &mut body, &mut cuts);
            joints.extend(joint(&self.body_tail, &body, &cuts));
            carry(&mut self.body_tail, &body, overlap);
        }
        joints
    }
}

/// None when the parts are only one.
fn joint(tail: &[u8], new: &[u8], cuts: &[usize]) -> Option<Joint> {
    let cuts: Vec<usize> = (cuts.iter().map(|c| c + tail.len()))
        .filter(|&c| c > 0 && c < tail.len() + new.len())
        .collect();
    (!cuts.is_empty()).then(|| Joint {
        bytes: [tail, new].concat(),
        cuts,
    })
}

/// Keep the last `max` bytes of the stream.
fn carry(tail: &mut Vec<u8>, data: &[u8], max: usize) {
    let new = &data[data.len().saturating_sub(max)..];
    let keep = tail.len().min(max - new.len());
    tail.drain(..tail.len() - keep);
    tail.extend_from_slice(new);
}

pub struct FlowTable {
    caps: Caps,
    /// How far back a joint reaches.
    overlap: usize,
    flows: HashMap<FlowKey, Entry>,
    order: BTreeMap<Order, FlowKey>,
    clock: u64,
    held: usize,
    /// For `inspect` to search and empty.
    pub finished: Vec<Finished>,
}

/// What one segment made readable, and whether it is proven to come from
/// the address it names.
pub struct Pushed {
    pub joints: Vec<Joint>,
    pub proven: bool,
}

impl FlowTable {
    pub fn new(caps: Caps, overlap: usize) -> Self {
        FlowTable {
            caps,
            overlap,
            flows: HashMap::new(),
            order: BTreeMap::new(),
            clock: 0,
            held: 0,
            finished: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.held
    }

    /// One segment of the client's, with or without bytes. `opening`: it
    /// answers a handshake.
    pub fn push(
        &mut self,
        key: FlowKey,
        (seq, payload): (u32, &[u8]),
        opening: Option<Opening>,
        now: Instant,
        stats: &Stats,
    ) -> Pushed {
        let answers = opening.is_some_and(|o| o.proven);
        // Every packet until the server's first byte carries the opening. One
        // that is far from the start says nothing about where the stream is.
        let opening = opening.filter(|o| Stream::new(o.start).within_reach(seq));
        if let Some(e) = self.flows.get(&key) {
            let other = match opening {
                // The ports were used again.
                Some(o) => e.start != Some(o.start),
                // Picked up in the middle, and now somewhere else entirely.
                None => e.start.is_none() && !e.stream.near(seq),
            };
            if other {
                self.remove(&key, stats);
            }
        }
        if !self.flows.contains_key(&key) {
            self.insert(key, Entry::new(seq, opening, now), stats);
        }
        let e = self.flows.get_mut(&key).expect("just inserted");
        let near = e.stream.near(seq);
        let proven = answers || e.proven && near;
        let pieces = e.stream.push(seq, payload);
        let joints = e.read(pieces, self.overlap, stats);
        // Segments from elsewhere do not keep a connection. If they are the
        // real ones (much was lost), it is picked up again after the silence.
        if near {
            self.settle(&key, now);
        }
        self.trim(stats);
        Pushed { joints, proven }
    }

    /// Finish one connection that has been idle, if there is one. One at a
    /// time, because what it held grows when it is laid out to be searched.
    pub fn expire(&mut self, now: Instant, stats: &Stats) -> bool {
        for class in [false, true] {
            if let Some((_, &key)) = self.order.range((class, 0)..=(class, u64::MAX)).next() {
                if now.saturating_duration_since(self.flows[&key].last) >= self.caps.idle {
                    self.remove(&key, stats);
                    return true;
                }
            }
        }
        false
    }

    fn insert(&mut self, key: FlowKey, e: Entry, stats: &Stats) {
        add(&stats.flows);
        self.order.insert(e.order, key);
        self.flows.insert(key, e);
    }

    /// Bring the entry's place in the order and its memory up to date.
    fn settle(&mut self, key: &FlowKey, now: Instant) {
        self.clock += 1;
        let e = self.flows.get_mut(key).expect("settled right after use");
        self.order.remove(&e.order);
        e.order = (e.proven, self.clock);
        self.order.insert(e.order, *key);
        e.last = now;
        let held = e.holding();
        self.held = self.held + held - e.held;
        e.held = held;
    }

    fn trim(&mut self, stats: &Stats) {
        while self.flows.len() > self.caps.flows || self.held > self.caps.bytes {
            let Some((_, &oldest)) = self.order.first_key_value() else {
                return;
            };
            add(&stats.flows_evicted);
            self.remove(&oldest, stats);
        }
    }

    fn remove(&mut self, key: &FlowKey, stats: &Stats) {
        let Some(mut e) = self.flows.remove(key) else {
            return;
        };
        self.order.remove(&e.order);
        self.held -= e.held;
        let pieces = e.stream.finish();
        let joints = e.read(pieces, self.overlap, stats);
        if !joints.is_empty() {
            self.finished.push(Finished {
                key: *key,
                joints,
                proven: e.proven,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Tcp;

    const SMALL: Caps = Caps {
        flows: 100,
        bytes: 256 * 1024,
        idle: Duration::from_secs(30),
    };

    fn key(n: u32) -> FlowKey {
        FlowKey {
            src: std::net::Ipv4Addr::from(0xc633_6400 + n).into(),
            dst: [192, 0, 2, 1].into(),
            src_port: 40000,
            dst_port: 80,
        }
    }

    fn packet(k: FlowKey, seq: u32, ack: u32, syn_ack: bool) -> Packet<'static> {
        Packet {
            src: k.src,
            dst: k.dst,
            src_port: k.src_port,
            dst_port: k.dst_port,
            blockable: !syn_ack,
            tcp: Some(Tcp { seq, ack, syn_ack }),
            payload: b"",
        }
    }

    #[test]
    fn only_the_number_the_host_sent_proves_a_client() {
        let (mut h, k) = (Handshakes::default(), key(1));
        let open = |proven| Some(Opening { start: 101, proven });
        assert_eq!(h.note(&packet(k, 101, 0, false), false), None, "no SYN-ACK");
        h.note(&packet(k.reversed(), 7000, 101, true), true);
        for ack in [0, 7000, 7002, 7001 + (1 << 31)] {
            assert_eq!(h.note(&packet(k, 101, ack, false), false), None, "{ack}");
        }
        assert_eq!(h.note(&packet(key(2), 101, 7001, false), false), None);
        assert_eq!(h.note(&packet(k, 101, 7001, false), false), open(true));
        h.note(&packet(k.reversed(), 7000, 101, true), true); // sent again
        assert_eq!(h.note(&packet(k, 101, 7001, false), false), open(true));
        for _ in 0..2 {
            h.note(&packet(k.reversed(), 9000, 101, true), true);
        }
        assert_eq!(
            h.note(&packet(k, 101, 9001, false), false),
            open(false),
            "two answers"
        );
        h.note(&packet(k.reversed(), 9000, 555, true), false);
        let o = h.note(&packet(k, 555, 9001, false), false);
        assert_eq!(o.map(|o| o.proven), Some(false), "not sent by this host");
    }

    #[test]
    fn a_proven_connection_keeps_its_proof_only_for_numbers_in_reach() {
        let (mut t, st) = (FlowTable::new(SMALL, 40), Stats::default());
        let now = Instant::now();
        let o = Opening {
            start: 1,
            proven: true,
        };
        assert!(t.push(key(1), (1, b""), Some(o), now, &st).proven);
        assert!(t.push(key(1), (1, b"abc"), None, now, &st).proven);
        assert!(!t.push(key(1), (1 << 30, b"abc"), None, now, &st).proven);
        assert!(!t.push(key(2), (1, b"abc"), None, now, &st).proven);
        // The same ports with another start are another connection.
        let o = Opening {
            start: 1 << 30,
            proven: false,
        };
        assert!(!t.push(key(1), (1 << 30, b"abc"), Some(o), now, &st).proven);
        assert!(!t.push(key(1), (1, b"abc"), None, now, &st).proven);
    }

    #[test]
    fn a_flood_stays_inside_the_limits_and_pushes_out_its_own_kind_first() {
        let (mut t, st) = (FlowTable::new(SMALL, 40), Stats::default());
        let now = Instant::now();
        let o = Opening {
            start: 1,
            proven: true,
        };
        t.push(key(0), (1, &b"real\n".repeat(8)), Some(o), now, &st);
        assert!(t.bytes() >= 40, "the tail counts too");
        for n in 1..5000 {
            // Behind a hole, so that it has to be kept.
            t.push(key(n), (1, b"a"), None, now, &st);
            t.push(key(n), (50, &[b'a'; 4000]), None, now, &st);
            t.push(key(n), (4050, b"a"), None, now, &st);
            assert!(t.len() <= SMALL.flows && t.bytes() <= SMALL.bytes);
        }
        assert!(t.flows.contains_key(&key(0)));
        assert_eq!(
            t.finished.len() as u64,
            st.snapshot().flows_evicted,
            "searched before it goes"
        );
        // The one used last is the last to go.
        t.push(key(4900), (1, b""), None, now, &st);
        for n in 5000..5098 {
            t.push(key(n), (1, b"a"), None, now, &st);
        }
        assert!(t.flows.contains_key(&key(4900)) && !t.flows.contains_key(&key(4999)));
        while t.expire(now + SMALL.idle, &st) {}
        assert_eq!((t.len(), t.bytes(), t.order.len()), (0, 0, 0));
        assert_eq!((t.finished.len(), st.snapshot().flow_gaps), (4999, 4999));
    }
}

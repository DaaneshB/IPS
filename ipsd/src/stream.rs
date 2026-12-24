//! One direction of one TCP connection, put back in order, within limits.
//! Where segments overlap, the copy that counts is the one Linux would take.

use std::borrow::Cow;
use std::collections::BTreeMap;

/// Waiting behind a hole, per connection. Past either limit the hole is
/// given up, never the bytes behind it.
const MAX_AHEAD_BYTES: usize = 16 * 1024;
const MAX_AHEAD_SEGMENTS: usize = 32;
/// A segment further ahead of the expected number, or further behind it, is
/// not from this connection.
const AHEAD: i32 = 1 << 20;
const BEHIND: i32 = 1 << 16;
/// What one waiting segment costs beside its bytes, about.
const SEGMENT_COST: usize = 128;

/// One segment's bytes that are next in the stream.
#[derive(Debug, PartialEq, Eq)]
pub struct Piece<'a> {
    /// Bytes are missing in front of it: nothing may be joined across.
    pub gap: bool,
    pub data: Cow<'a, [u8]>,
}

pub struct Stream {
    /// Sequence number of the next byte.
    next: u32,
    /// The same as a count, so that order survives the 32-bit wrap.
    pos: u64,
    ahead: BTreeMap<u64, Vec<u8>>,
    ahead_bytes: usize,
}

impl Stream {
    pub fn new(start: u32) -> Self {
        Stream {
            next: start,
            pos: 0,
            ahead: BTreeMap::new(),
            ahead_bytes: 0,
        }
    }

    /// Memory held, about.
    pub fn held(&self) -> usize {
        self.ahead_bytes + self.ahead.len() * SEGMENT_COST
    }

    pub fn near(&self, seq: u32) -> bool {
        (-BEHIND..=AHEAD).contains(&(seq.wrapping_sub(self.next) as i32))
    }

    /// Close enough to the start of the stream to be followed from there.
    pub fn within_reach(&self, seq: u32) -> bool {
        (0..=MAX_AHEAD_BYTES as i32).contains(&(seq.wrapping_sub(self.next) as i32))
    }

    /// The pieces this segment made readable, one for each segment: none
    /// while a hole is open.
    pub fn push<'a>(&mut self, seq: u32, payload: &'a [u8]) -> Vec<Piece<'a>> {
        if payload.is_empty() || !self.near(seq) {
            return Vec::new();
        }
        let delta = seq.wrapping_sub(self.next) as i32;
        let mut out = Vec::new();
        if delta <= 0 {
            let old = delta.unsigned_abs() as usize;
            if old >= payload.len() {
                return out;
            }
            // The next bytes: they win over what waits in the same place.
            self.advance((payload.len() - old) as u64);
            out.push(Piece {
                gap: false,
                data: Cow::Borrowed(&payload[old..]),
            });
            self.drain(false, &mut out);
        } else {
            self.insert(self.pos + delta as u64, payload);
            while self.ahead_bytes > MAX_AHEAD_BYTES || self.ahead.len() > MAX_AHEAD_SEGMENTS {
                self.skip_hole(&mut out);
            }
        }
        out
    }

    /// Nothing more is coming: what still waits, hole by hole.
    pub fn finish(&mut self) -> Vec<Piece<'static>> {
        let mut out = Vec::new();
        while !self.ahead.is_empty() {
            self.skip_hole(&mut out);
        }
        out
    }

    fn skip_hole(&mut self, out: &mut Vec<Piece<'_>>) {
        if let Some(&first) = self.ahead.keys().next() {
            self.advance(first - self.pos);
            self.drain(true, out);
        }
    }

    fn advance(&mut self, n: u64) {
        self.pos += n;
        self.next = self.next.wrapping_add(n as u32);
    }

    /// Everything that now follows without a hole. `gap` is about the first.
    fn drain(&mut self, mut gap: bool, out: &mut Vec<Piece<'_>>) {
        while let Some((&at, _)) = self.ahead.first_key_value() {
            if at > self.pos {
                return;
            }
            let mut data = self.take(at);
            let old = (self.pos - at) as usize;
            if old >= data.len() {
                continue;
            }
            data.drain(..old);
            self.advance(data.len() as u64);
            out.push(Piece {
                gap: std::mem::take(&mut gap),
                data: Cow::Owned(data),
            });
        }
    }

    fn take(&mut self, at: u64) -> Vec<u8> {
        let data = self.ahead.remove(&at).unwrap_or_default();
        self.ahead_bytes -= data.len();
        data
    }

    /// As Linux queues it: segments that this one covers are replaced, one
    /// that reaches further stays, and in what two still share the one that
    /// starts first is read (`drain`).
    fn insert(&mut self, start: u64, data: &[u8]) {
        let end = start + data.len() as u64;
        if let Some((&at, before)) = self.ahead.range(..=start).next_back() {
            if at + before.len() as u64 >= end {
                return;
            }
        }
        while let Some((&at, next)) = self.ahead.range(start..end).next() {
            if at + next.len() as u64 > end {
                break;
            }
            self.take(at);
        }
        self.ahead_bytes += data.len();
        self.ahead.insert(start, data.to_vec());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(pieces: Vec<Piece<'_>>) -> Vec<(bool, String)> {
        pieces
            .into_iter()
            .map(|p| (p.gap, String::from_utf8_lossy(&p.data).into_owned()))
            .collect()
    }

    #[test]
    fn order_overlap_and_the_number_wrapping_round() {
        let mut s = Stream::new(u32::MAX - 1);
        assert_eq!(text(s.push(2, b"efgh")), []);
        assert_eq!(text(s.push(0, b"cd")), []);
        let all = ["ab", "cd", "efgh"].map(|t| (false, t.to_string()));
        assert_eq!(text(s.push(u32::MAX - 1, b"ab")), all);
        assert_eq!(text(s.push(2, b"efgh")), [], "sent again");
        assert_eq!(text(s.push(4, b"ghij")), [(false, "ij".into())]);
        assert_eq!(s.held(), 0);
    }

    #[test]
    fn a_hole_is_given_up_at_the_limit_or_the_end() {
        let mut s = Stream::new(0);
        assert_eq!(text(s.push(5, b"late")), []);
        assert_eq!(text(s.push(20, b"r")), []);
        assert_eq!(
            text(s.finish()),
            [(true, "late".into()), (true, "r".into())]
        );
        let mut s = Stream::new(0);
        let mut got = 0;
        for i in 0..100 {
            let out = s.push(1 + i * 1000, &[b'x'; 1000]);
            got += out.iter().map(|p| p.data.len()).sum::<usize>();
            assert!(s.held() <= MAX_AHEAD_BYTES + MAX_AHEAD_SEGMENTS * SEGMENT_COST);
        }
        assert_eq!(got, 100_000);
    }

    #[test]
    fn overlaps_are_settled_as_linux_does() {
        let read = |segments: &[(u32, &[u8])]| {
            let mut s = Stream::new(0);
            let mut all = Vec::new();
            for (seq, data) in segments {
                all.extend(s.push(*seq, data));
            }
            let got = all.iter().flat_map(|p| p.data.to_vec()).collect();
            assert_eq!(s.held(), 0);
            String::from_utf8(got).unwrap()
        };
        assert_eq!(
            read(&[(2, b"XX"), (0, b"abcdef")]),
            "abcdef",
            "next in line"
        );
        assert_eq!(read(&[(2, b"XXXXXX"), (0, b"abcd")]), "abcdXXXX");
        assert_eq!(
            read(&[(3, b"XX"), (2, b"cdef"), (0, b"ab")]),
            "abcdef",
            "covered"
        );
        assert_eq!(read(&[(2, b"cdef"), (3, b"XX"), (0, b"ab")]), "abcdef");
        assert_eq!(
            read(&[(2, b"cd"), (3, b"XX"), (0, b"ab")]),
            "abcdX",
            "the one before"
        );
        assert_eq!(
            read(&[(4, b"ef"), (2, b"cdX"), (0, b"ab")]),
            "abcdXf",
            "starts first"
        );
        assert_eq!(
            read(&[(5, b"aaaa"), (5, b"nion sel"), (0, b"q=1 u")]),
            "q=1 union sel",
            "longer from the same place"
        );
        assert_eq!(read(&[(0, b"ab"), (0, b"XXcd")]), "abcd", "already read");
    }

    #[test]
    fn far_away_numbers_are_ignored() {
        let mut s = Stream::new(0);
        assert_eq!(text(s.push(1 << 21, b"x")), []);
        assert_eq!(text(s.push(1 << 31, b"x")), []);
        assert_eq!(text(s.push(0, b"y")), [(false, "y".into())]);
    }

    /// Any order, any overlap, from one true text: what comes out is that text.
    #[test]
    fn random_segments_give_the_text_back() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut next = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        for _ in 0..20_000 {
            let start = next(1 << 32) as u32;
            let all: Vec<u8> = (0..1 + next(200)).map(|_| next(256) as u8).collect();
            let mut s = Stream::new(start);
            let mut got = Vec::new();
            for _ in 0..next(20) {
                let a = next(all.len());
                let b = a + next((all.len() - a).min(40) + 1);
                for p in s.push(start.wrapping_add(a as u32), &all[a..b]) {
                    assert!(!p.gap);
                    got.extend_from_slice(&p.data);
                }
            }
            for p in s.push(start, &all) {
                got.extend_from_slice(&p.data);
            }
            assert_eq!(got, all);
            assert_eq!(s.held(), 0);
        }
    }
}

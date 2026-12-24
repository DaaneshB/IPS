//! Multi-pattern matching with the Python sensor's semantics
//! (`PatternMatcher.find_all_matches`):
//!
//! * normalise (decode once), then case-fold the whole payload;
//! * every rule whose pattern occurs, each once, scoped by destination port;
//! * ordered by where the pattern ends; at the same end, the longer pattern
//!   first (pyahocorasick's order, which the Python fallback also follows).
//!
//! Overlapping search, not leftmost-first: with a non-overlapping scan,
//! "../../etc/passwd" fires the traversal rule and swallows the credential
//! rule -- the bug socd had and fixed the same way.

use crate::normalize::{decode_ignore, fold, normalize_payload, unquoted};
use crate::rules::Rule;
use aho_corasick::{AhoCorasick, MatchKind};

pub struct Matcher {
    rules: Vec<Rule>,
    /// Pattern index -> rule index. Patterns are unique per rules.json (the
    /// compiler refuses duplicates), but an empty one is skipped, so the
    /// mapping is kept rather than assumed to be the identity.
    owner: Vec<usize>,
    automaton: AhoCorasick,
    pub decode: bool,
    /// Bytes in the longest pattern.
    pub longest: usize,
}

impl Matcher {
    pub fn new(rules: Vec<Rule>, decode: bool) -> anyhow::Result<Self> {
        let mut patterns = Vec::new();
        let mut owner = Vec::new();
        for (i, rule) in rules.iter().enumerate() {
            let folded = fold(&rule.pattern);
            if folded.is_empty() {
                continue;
            }
            patterns.push(folded);
            owner.push(i);
        }
        let automaton = AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .ascii_case_insensitive(true)
            .kind(Some(aho_corasick::AhoCorasickKind::DFA))
            .build(&patterns)?;
        Ok(Self {
            longest: patterns.iter().map(|p| p.len()).max().unwrap_or(0),
            rules,
            owner,
            automaton,
            decode,
        })
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Every matching rule for this payload on this port.
    pub fn find_all(&self, payload: &str, dst_port: u16) -> Vec<&Rule> {
        let mut sc = Scratch::default();
        self.scan(payload.as_bytes(), dst_port, &mut sc);
        sc.found.iter().map(|&(_, _, i)| &self.rules[i]).collect()
    }

    /// The hot path. `payload` is the bytes off the wire; `sc.found` holds
    /// the matching rules, in the Python order, as (end, order, rule index).
    /// ASCII, which is almost everything, is searched where it lies: the
    /// automaton ignores ASCII case, so nothing is folded or copied. Any
    /// non-ASCII byte takes the full decode + casefold path.
    pub fn scan(&self, payload: &[u8], dst_port: u16, sc: &mut Scratch) {
        sc.found.clear();
        sc.seen.clear();
        sc.seen.resize(self.rules.len(), false);
        let escapes = self.decode && payload.iter().any(|b| matches!(b, b'%' | b'+'));
        if payload.is_ascii() && !escapes {
            self.collect(payload, dst_port, sc);
        } else {
            let mut text = std::mem::take(&mut sc.text);
            text.clear();
            let ascii = payload.is_ascii() && {
                text.extend_from_slice(payload);
                text.push(b'\n');
                unquote_plus(payload, &mut text);
                if text[payload.len() + 1..] == *payload {
                    text.truncate(payload.len());
                }
                text.is_ascii()
            };
            if ascii {
                self.collect(&text, dst_port, sc);
            } else {
                let raw = decode_ignore(payload);
                let folded = fold(&if self.decode {
                    normalize_payload(&raw)
                } else {
                    raw
                });
                self.collect(folded.as_bytes(), dst_port, sc);
            }
            sc.text = text;
        }
        sc.found.sort_unstable();
    }

    /// The rules that match only because these bytes are side by side: an
    /// occurrence reaches over one of the `cuts`. Each part has been searched
    /// alone before, so what lies inside one is not news.
    pub fn over_cuts(
        &self,
        bytes: &[u8],
        cuts: &[usize],
        port: u16,
        sc: &mut Scratch,
    ) -> Vec<usize> {
        self.scan(bytes, port, sc);
        if sc.found.is_empty() {
            return Vec::new();
        }
        let mut apart = Vec::with_capacity(bytes.len() + cuts.len());
        let mut at = 0;
        for &cut in cuts {
            apart.extend_from_slice(&bytes[at..cut]);
            apart.push(0); // in no pattern
            at = cut;
        }
        apart.extend_from_slice(&bytes[at..]);
        // As sent and decoded are counted by themselves: `scan` searches the
        // second only where it differs, which a cut can change.
        let count = |b: &[u8]| {
            let raw = decode_ignore(b);
            let mut n = vec![[0u32; 2]; self.rules.len()];
            self.occurrences(&raw, 0, &mut n);
            if self.decode {
                self.occurrences(&unquoted(&raw), 1, &mut n);
            }
            n
        };
        let (joined, apart) = (count(bytes), count(&apart));
        let more = |i: usize| (0..2).any(|k| joined[i][k] > apart[i][k]);
        (sc.found.iter().map(|&(_, _, i)| i))
            .filter(|&i| more(i))
            .collect()
    }

    fn occurrences(&self, text: &str, k: usize, n: &mut [[u32; 2]]) {
        for m in self.automaton.find_overlapping_iter(&fold(text)) {
            n[self.owner[m.pattern().as_usize()]][k] += 1;
        }
    }

    /// First occurrence per rule only, so a payload that repeats a pattern
    /// ten thousand times costs no memory and nothing to sort.
    fn collect(&self, hay: &[u8], dst_port: u16, sc: &mut Scratch) {
        for m in self.automaton.find_overlapping_iter(hay) {
            let i = self.owner[m.pattern().as_usize()];
            if std::mem::replace(&mut sc.seen[i], true) || !self.rules[i].ports.contains(&dst_port)
            {
                continue;
            }
            sc.found.push((m.end(), usize::MAX - m.len(), i));
        }
    }
}

/// Reused by one worker for every packet it inspects.
#[derive(Default)]
pub struct Scratch {
    text: Vec<u8>,
    seen: Vec<bool>,
    pub found: Vec<(usize, usize, usize)>,
}

/// `urllib.parse.unquote_plus` on bytes; an invalid escape is left alone.
fn unquote_plus(src: &[u8], out: &mut Vec<u8>) {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut i = 0;
    while i < src.len() {
        match (
            src[i],
            src.get(i + 1).copied().and_then(hex),
            src.get(i + 2).copied().and_then(hex),
        ) {
            (b'%', Some(h), Some(l)) => {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
            (b'+', ..) => out.push(b' '),
            (b, ..) => out.push(b),
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str, pattern: &str, ports: &[u16]) -> Rule {
        Rule {
            name: name.into(),
            pattern: pattern.into(),
            ports: ports.to_vec(),
            action: None,
            severity: None,
            rule_id: None,
        }
    }

    #[test]
    fn all_matches_once_in_payload_order() {
        let m = Matcher::new(
            vec![
                rule("Traversal", "../", &[80]),
                rule("Passwd", "/etc/passwd", &[80]),
                rule("Elsewhere", "etc", &[21]),
            ],
            true,
        )
        .unwrap();
        let names: Vec<&str> = m
            .find_all("GET /../../etc/passwd/../ HTTP/1.1", 80)
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(names, vec!["Traversal", "Passwd"]);
    }

    #[test]
    fn same_end_longer_first() {
        let m = Matcher::new(
            vec![
                rule("short", "vizxv", &[23]),
                rule("long", "7ujmko0vizxv", &[23]),
            ],
            true,
        )
        .unwrap();
        let names: Vec<&str> = m
            .find_all("7ujMko0vizxv", 23)
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(names, vec!["long", "short"]);
    }

    #[test]
    fn decoded_and_folded() {
        let m = Matcher::new(vec![rule("sqli", "union select", &[80])], true).unwrap();
        assert_eq!(m.find_all("q=1+UNION+SELECT+1", 80).len(), 1);
        assert_eq!(m.find_all("q=1%20union%20select", 80).len(), 1);
        let raw = Matcher::new(vec![rule("sqli", "union select", &[80])], false).unwrap();
        assert!(raw.find_all("q=1%20union%20select", 80).is_empty());
    }

    /// `scan` against the plain way to do it, on random payloads made of
    /// pieces that sit on every one of its paths.
    #[test]
    fn agrees_with_the_obvious_implementation() {
        let patterns = [
            "union select",
            "../",
            "/etc/",
            "'--",
            "%27",
            "\u{df}x",
            "\n",
            "a+b",
            "s",
        ];
        let rules: Vec<Rule> = patterns
            .iter()
            .enumerate()
            .map(|(i, p)| rule(p, p, if i % 4 == 3 { &[81] } else { &[80, 81] }))
            .collect();
        let pieces: [&[u8]; 20] = [
            b"UNION",
            b" ",
            b"+",
            b"%20",
            b"select",
            b"..",
            b"/",
            b"%2f",
            b"etc",
            b"'",
            b"--",
            b"%27",
            b"%25",
            b"%",
            b"\xff",
            b"\xc3",
            b"\x9f",
            b"X",
            b"\n",
            b"\xc5\xbf",
        ];
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut next = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let mut hits = 0;
        for decode in [true, false] {
            let m = Matcher::new(rules.clone(), decode).unwrap();
            let mut sc = Scratch::default();
            for _ in 0..50_000 {
                let mut payload = Vec::new();
                for _ in 0..next(12) {
                    payload.extend_from_slice(pieces[next(20)]);
                }
                let port = 80 + next(2) as u16;
                let raw = decode_ignore(&payload);
                let text = fold(&if decode { normalize_payload(&raw) } else { raw });
                let mut want: Vec<(usize, usize, usize)> = rules
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.ports.contains(&port))
                    .filter_map(|(i, r)| {
                        let p = fold(&r.pattern);
                        text.find(&p)
                            .map(|at| (at + p.len(), usize::MAX - p.len(), i))
                    })
                    .collect();
                want.sort_unstable();
                m.scan(&payload, port, &mut sc);
                assert_eq!(sc.found, want, "{payload:?} decode={decode}");
                hits += want.len();
            }
        }
        assert!(hits > 50_000, "{hits}");
    }
}

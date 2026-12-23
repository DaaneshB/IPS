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

use crate::normalize::{fold, normalize_payload};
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
            .build(&patterns)?;
        Ok(Self {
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
        let text = if self.decode {
            normalize_payload(payload)
        } else {
            payload.to_string()
        };
        let folded = fold(&text);
        let mut hits: Vec<(usize, usize, usize)> = self
            .automaton
            .find_overlapping_iter(&folded)
            .map(|m| {
                (
                    m.end(),
                    usize::MAX - (m.end() - m.start()),
                    self.owner[m.pattern().as_usize()],
                )
            })
            .collect();
        hits.sort_unstable();
        let mut seen = vec![false; self.rules.len()];
        let mut out = Vec::new();
        for (_, _, rule_idx) in hits {
            let rule = &self.rules[rule_idx];
            if seen[rule_idx] || !rule.ports.contains(&dst_port) {
                continue;
            }
            seen[rule_idx] = true;
            out.push(rule);
        }
        out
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
}

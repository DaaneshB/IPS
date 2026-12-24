//! The rules this repository ships, Configurations/rules.json, each on every
//! one of its ports. Made from the file itself, so a new rule is covered the
//! day it is compiled.

use ips_core::flows::{Opening, CAPS};
use ips_core::inspect::Inspector;
use ips_core::matcher::Matcher;
use ips_core::normalize::{decode_ignore, fold, normalize_payload};
use ips_core::packet::{Packet, Tcp};
use ips_core::rules::{load_rules, Rule};
use ips_core::stats::Stats;
use std::path::Path;
use std::time::Instant;

fn shipped() -> Vec<Rule> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    load_rules(&root.join("../Configurations/rules.json")).unwrap()
}

/// What the matcher should find, worked out the slow and plain way: rules in
/// the order their patterns end, the longer first where two end together.
fn plainly(rules: &[Rule], raw: &[u8], port: u16, decode: bool) -> Vec<String> {
    let text = decode_ignore(raw);
    let text = fold(&if decode {
        normalize_payload(&text)
    } else {
        text
    });
    let mut found: Vec<_> = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.ports.contains(&port))
        .filter_map(|(i, r)| {
            let pattern = fold(&r.pattern);
            let end = text.find(&pattern)? + pattern.len();
            Some((end, usize::MAX - pattern.len(), i))
        })
        .collect();
    found.sort_unstable();
    found.iter().map(|f| rules[f.2].pattern.clone()).collect()
}

fn found(m: &Matcher, raw: &[u8], port: u16) -> Vec<String> {
    m.find_all(&decode_ignore(raw), port)
        .iter()
        .map(|r| r.pattern.clone())
        .collect()
}

#[test]
fn every_rule_fires_on_every_port_it_names() {
    let rules = shipped();
    assert!(rules.len() > 50, "only {} rules", rules.len());
    for decode in [true, false] {
        let m = Matcher::new(rules.clone(), decode).unwrap();
        for rule in &rules {
            for &port in &rule.ports {
                let request = format!("GET /x?{} HTTP/1.1", rule.pattern);
                for payload in [request, rule.pattern.to_uppercase()] {
                    let got = found(&m, payload.as_bytes(), port);
                    assert_eq!(got, plainly(&rules, payload.as_bytes(), port, decode));
                    // Decoding turns a pattern's own '+' or %xx into something
                    // else, but the payload as sent is searched as well.
                    assert!(got.contains(&rule.pattern), "{payload:?} on {port}");
                }
            }
        }
    }
}

#[test]
fn text_that_is_easy_to_get_wrong() {
    let rules = shipped();
    let sqli = "union select";
    // (payload, port, found when decoding, found when not)
    let cases: [(&[u8], u16, bool, bool); 13] = [
        (b"GET /?q=1 UNION SELECT 1", 80, true, true),
        ("GET /?q=1 union \u{17f}elect 1".as_bytes(), 80, true, true), // long s is an s
        ("GET /?q=\u{df} union select".as_bytes(), 80, true, true),
        (b"GET /?q=1 uni\xffon select 1", 80, true, true), // a bad byte is dropped
        (b"GET /?q=1%20union%20select%201", 80, true, false),
        (b"GET /?q=1+union+select+1", 80, true, false),
        (b"GET /?q=1%2520union%2520select", 80, false, false), // decoded once only
        (b"GET /?q=%ff%fe union select", 80, true, true),
        (b"GET /?q=%zz union select", 80, true, true),
        (b"\x00\x01\x02 union select", 80, true, true),
        (b"GET /?q=1 union select 1", 8081, false, false), // no rule on this port
        (b"GET /?q=%zz", 80, false, false),
        (b"", 80, false, false),
    ];
    for (decode, m) in [true, false].map(|d| (d, Matcher::new(rules.clone(), d).unwrap())) {
        for (raw, port, decoded, as_sent) in cases {
            let got = found(&m, raw, port);
            let want = if decode { decoded } else { as_sent };
            assert_eq!(
                got.iter().any(|p| p == sqli),
                want,
                "{:?} decode={decode}: {got:?}",
                String::from_utf8_lossy(raw)
            );
            assert_eq!(got, plainly(&rules, raw, port, decode));
        }
    }
}

/// One request sent in the given pieces on a connection of its own; the
/// patterns found, all pieces together.
fn sent_in_pieces(m: &Matcher, pieces: &[&[u8]], port: u16) -> Vec<String> {
    let (mut inspector, stats, now) = (Inspector::new(m, CAPS), Stats::default(), Instant::now());
    let mut seq = 1000;
    let mut hits = Vec::new();
    let opening = Opening {
        start: seq,
        proven: true,
    };
    for (n, &payload) in [&b""[..]].iter().chain(pieces).enumerate() {
        let p = Packet {
            src: [192, 0, 2, 9].into(),
            dst: [192, 0, 2, 1].into(),
            src_port: 4000,
            dst_port: port,
            blockable: true,
            tcp: Some(Tcp {
                seq,
                ack: 1,
                syn_ack: false,
            }),
            payload,
        };
        seq += payload.len() as u32;
        hits.extend(
            inspector
                .packet(m, &p, (n == 0).then_some(opening), now, &stats)
                .hits,
        );
    }
    while inspector.expire(now + CAPS.idle, &stats) {}
    for (_, f) in inspector.finished(m) {
        hits.extend(f.hits);
    }
    let mut patterns: Vec<_> = hits.iter().map(|&i| m.rules()[i].pattern.clone()).collect();
    patterns.sort();
    patterns.dedup();
    patterns
}

#[test]
fn a_keyword_cut_anywhere_is_found_and_nothing_is_added() {
    let rules = shipped();
    let m = Matcher::new(rules.clone(), true).unwrap();
    for rule in &rules {
        for &port in &rule.ports {
            let request = format!("GET /x?{} HTTP/1.1\r\n\r\n", rule.pattern);
            let request = request.as_bytes();
            let mut whole = found(&m, request, port);
            whole.sort();
            assert_eq!(sent_in_pieces(&m, &[request], port), whole);
            for cut in 8..7 + rule.pattern.len() {
                let (a, b) = request.split_at(cut);
                let got = sent_in_pieces(&m, &[a, b], port);
                assert_eq!(got, whole, "{:?} on {port}, cut at {cut}", rule.pattern);
            }
        }
    }
}

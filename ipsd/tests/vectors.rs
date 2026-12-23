//! The Rust matcher against the Python one, on vectors.json
//! (written by `python -m tools.export_matcher_vectors` from IPS/).

use base64::Engine;
use ips_core::matcher::Matcher;
use ips_core::normalize::decode_ignore;
use ips_core::rules::load_rules;
use serde_json::Value;
use std::path::Path;

#[test]
fn matches_what_python_matches() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let rules = load_rules(&root.join("../Configurations/rules.json")).unwrap();
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("tests/vectors.json")).unwrap())
            .unwrap();
    let matchers = [
        ("decode", Matcher::new(rules.clone(), true).unwrap()),
        ("raw", Matcher::new(rules, false).unwrap()),
    ];

    let mut failures = Vec::new();
    let vectors = doc["vectors"].as_array().unwrap();
    for v in vectors {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(v["payload_b64"].as_str().unwrap())
            .unwrap();
        let port = v["port"].as_u64().unwrap() as u16;
        let text = decode_ignore(&raw);
        for (key, m) in &matchers {
            let got: Vec<&str> = m
                .find_all(&text, port)
                .iter()
                .map(|r| r.name.as_str())
                .collect();
            let want: Vec<&str> = v[*key]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n.as_str().unwrap())
                .collect();
            if got != want {
                failures.push(format!(
                    "{key} port {port} {:?}: python {want:?}, rust {got:?}",
                    String::from_utf8_lossy(&raw)
                ));
            }
        }
    }
    assert!(vectors.len() > 100, "too few vectors: {}", vectors.len());
    assert!(
        failures.is_empty(),
        "{} of {} disagree:\n{}",
        failures.len(),
        vectors.len() * 2,
        failures[..failures.len().min(20)].join("\n")
    );
}

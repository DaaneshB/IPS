//! The `ipsd` program from outside: what the other repositories and scripts
//! run, and what it answers.

use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// Without the caller's own IPS_* settings.
fn ipsd(args: &[&str], env: &[(&str, &str)], input: &str) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ipsd"));
    for (name, _) in std::env::vars().filter(|(n, _)| n.starts_with("IPS_")) {
        cmd.env_remove(name);
    }
    let mut child = cmd
        .current_dir(repo())
        .args(args)
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It may refuse, and end, before it has read anything.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

fn lines(out: &Output) -> Vec<Value> {
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn match_answers_each_payload_in_order() {
    let ask = |payload: &str, port| json!({"payload": payload, "port": port}).to_string() + "\n";
    let input =
        ask("GET /?q=1 union select 1\r\n", 80) + &ask("hello", 80) + &ask("é union select", 3000);
    let names = |v: &Value| -> Vec<String> {
        let all = v.as_array().unwrap().iter();
        all.map(|r| r["pattern"].as_str().unwrap().into()).collect()
    };
    let out = lines(&ipsd(&["match"], &[], &input));
    assert_eq!(out.len(), 3);
    assert!(names(&out[0]).contains(&"union select".into()));
    assert!(out[0][0]["name"].is_string());
    assert!(names(&out[1]).is_empty() && names(&out[2]).is_empty());
    let out = lines(&ipsd(&["match"], &[("IPS_EXTRA_PORTS", "3000")], &input));
    assert!(names(&out[2]).contains(&"union select".into()));
}

#[test]
fn match_names_the_rule_of_the_alert_first() {
    let ask = |env: &[(&str, &str)], payload: &str| -> Vec<String> {
        let input = json!({"payload": payload, "port": 80}).to_string();
        let answer = &lines(&ipsd(&["match"], env, &input))[0];
        let all = answer.as_array().unwrap().iter();
        all.map(|r| r["pattern"].as_str().unwrap().into()).collect()
    };
    let both = "GET /?q=<script>&r=union select HTTP/1.1";
    assert_eq!(ask(&[], both), ["<script", "union select"]);
    let encoded = "GET /?q=union s%65lect HTTP/1.1";
    assert_eq!(ask(&[], encoded), ["union select"]);
    assert!(ask(&[("IPS_DECODE_PAYLOADS", "0")], encoded).is_empty());
}

/// The words are part of what people search for.
#[test]
fn a_bad_rules_file_is_refused() {
    let path = std::env::temp_dir().join(format!("ipsd-rules-{}.json", std::process::id()));
    let refused = |hint: &str| {
        let out = ipsd(&["match", "--rules", path.to_str().unwrap()], &[], "");
        let said = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(!out.status.success() && said.contains(hint), "{said}");
    };
    refused("rules file not found");
    std::fs::write(&path, "{not json").unwrap();
    refused("invalid JSON");
    std::fs::write(&path, "[]").unwrap();
    refused("no signatures");
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn match_refuses_a_line_it_cannot_read() {
    let out = ipsd(&["match"], &[], "{\"payload\": \"x\"}\n");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("line 1"));
}

/// tests/edge.pcap: one odd packet per source port, 40001 to 40012.
#[test]
fn replay_reads_odd_packets_the_right_way() {
    let args = ["replay", "--pcap", "ipsd/tests/edge.pcap", "--events", "-"];
    let events: HashMap<u64, Value> = lines(&ipsd(&args, &[], ""))
        .into_iter()
        .map(|e| (e["src_port"].as_u64().unwrap(), e))
        .collect();
    let rules = |port: u64| events[&port]["rules"].as_array().unwrap().len();
    let may_block = |port: u64| events[&port]["blockable"] == true;

    assert!(may_block(40001) && rules(40001) > 0);
    assert!(!may_block(40002), "a SYN proves nothing");
    assert!(!may_block(40003), "nor does a segment without ACK");
    assert!(!may_block(40004) && rules(40004) > 0, "UDP");
    assert!(events[&40005]["src_ip"] == "2001:db8::9" && rules(40005) > 0);
    assert!(!events.contains_key(&40006), "nothing to inspect");
    assert_eq!(rules(40007), 0, "no rule on 8081");
    assert!(rules(40008) > 0, "bytes that are not UTF-8");
    assert!(rules(40009) > 0, "the long s is an s");
    assert!(rules(40010) >= 2, "several rules, one event");
    assert!(rules(40011) > 0, "JNDI over LDAP");
    assert!(rules(40012) > 0, "the first IPv6 fragment");
    assert_eq!(events.len(), 11, "and nothing made of the second");
}

#[test]
fn the_demo_capture_trips_every_rule() {
    let text = std::fs::read_to_string(repo().join("Configurations/rules.json")).unwrap();
    let rules: Vec<Value> = serde_json::from_str(&text).unwrap();
    let want: BTreeSet<String> = rules
        .iter()
        .map(|r| r["name"].as_str().unwrap().into())
        .collect();
    let args = ["replay", "--pcap", "demo/traffic.pcap", "--events", "-"];
    let mut got = BTreeSet::new();
    let mut quiet = 0;
    for e in lines(&ipsd(&args, &[], "")) {
        let names = e["rules"].as_array().unwrap();
        quiet += usize::from(names.is_empty());
        got.extend(names.iter().map(|n| n.as_str().unwrap().to_string()));
    }
    let missing: Vec<_> = want.difference(&got).collect();
    assert!(
        missing.is_empty(),
        "run python -m tools.make_demo_pcap: {missing:?}"
    );
    assert!(
        quiet > want.len(),
        "ordinary requests raise no alert: {quiet}"
    );
}

/// How many alerts, after one second at this rate.
fn demo_alerts(rate: &str) -> usize {
    let log = std::env::temp_dir().join(format!("ipsd-demo-{}-{rate}.log", std::process::id()));
    let _ = std::fs::remove_file(&log);
    // Block mode has to be ignored: on lo it would be allowed to start.
    let env = [
        ("IPS_LOG_FILE", log.to_str().unwrap()),
        ("IPS_MODE", "block"),
    ];
    let mut args = vec!["demo", "--pcap", "demo/traffic.pcap"];
    args.extend(["--rate", rate, "--seconds", "1"]);
    assert!(ipsd(&args, &env, "").status.success());
    let text = std::fs::read_to_string(&log).unwrap();
    std::fs::remove_file(&log).unwrap();
    assert!(text.lines().next().unwrap().contains("[INFO] Demo: "));
    assert!(!text.contains("[BLOCK]"));
    text.matches("] [ALERT] Detected ").count()
}

#[test]
fn the_demo_keeps_its_pace_and_starts_over() {
    let all = std::fs::read_to_string(repo().join("Configurations/rules.json")).unwrap();
    let one_round = all.matches("\"name\"").count();
    let (slow, fast) = (demo_alerts("30"), demo_alerts("5000"));
    assert!((1..=30).contains(&slow), "{slow}");
    assert!(fast > one_round, "{fast}");
}

#[test]
fn the_demo_refuses_a_log_it_cannot_write() {
    let env = [("IPS_LOG_FILE", "no/such/folder/x.log")];
    let args = ["demo", "--pcap", "demo/traffic.pcap", "--seconds", "1"];
    assert_eq!(ipsd(&args, &env, "").status.code(), Some(1));
}

#[test]
fn the_demo_needs_sensible_numbers() {
    for bad in [["--rate", "0"], ["--rate", "nan"], ["--seconds", "-1"]] {
        let args = [&["demo", "--pcap", "demo/traffic.pcap"][..], &bad].concat();
        assert_eq!(ipsd(&args, &[], "").status.code(), Some(1), "{bad:?}");
    }
}

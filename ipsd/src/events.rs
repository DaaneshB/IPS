//! What the sensor writes when a packet matches: the ALERT line of
//! ips_events.log, the NDJSON detection the SIEM collector reads, and the
//! per-payload event `ips-eval` scores. The SIEM parses the first two, so
//! their shape is a contract with it.

use crate::rules::Rule;
use serde::Serialize;
use serde_json::{json, Value};

/// The SIEM payload cap: attacker-controlled, so bounded before it is sent.
pub const MAX_SIEM_PAYLOAD_CHARS: usize = 2048;

/// One line of ips_events.log. `timestamp` is `%Y-%m-%d %H:%M:%S.mmm`; it is a
/// parameter so tests (and replay, which stamps lines with the capture
/// time) can fix it.
pub fn log_line(
    timestamp: &str,
    event_type: &str,
    message: &str,
    src_ip: Option<&str>,
    attack_type: Option<&str>,
    port: Option<u16>,
    response_time_s: Option<f64>,
) -> String {
    let mut line = format!("[{timestamp}] [{event_type}] {message}");
    if let Some(ip) = src_ip.filter(|s| !s.is_empty()) {
        line.push_str(&format!(" | SRC_IP: {ip}"));
    }
    if let Some(attack) = attack_type.filter(|s| !s.is_empty()) {
        line.push_str(&format!(" | ATTACK: {attack}"));
    }
    if let Some(p) = port.filter(|p| *p != 0) {
        line.push_str(&format!(" | PORT: {p}"));
    }
    if let Some(t) = response_time_s {
        line.push_str(&format!(" | RESPONSE_TIME: {:.2}ms", t * 1000.0));
    }
    line
}

fn also(matched: &[&Rule]) -> String {
    if matched.len() < 2 {
        return String::new();
    }
    let names: Vec<&str> = matched[1..].iter().map(|r| r.name.as_str()).collect();
    format!(" (also: {})", names.join("; "))
}

/// The ALERT line for one packet: the first rule is the attack, the rest are
/// named in the message. Not a new ` | KEY:` field -- the SIEM's log mapper
/// parses the known trailing fields and would stop at an unknown one.
pub fn alert_line(
    timestamp: &str,
    matched: &[&Rule],
    src_ip: &str,
    dst_port: u16,
    seconds: f64,
) -> String {
    let primary = matched[0];
    let also = also(matched);
    let message = format!(
        "Detected {}{also} from {src_ip}:{dst_port} in {:.2}ms",
        primary.name,
        seconds * 1000.0
    );
    log_line(
        timestamp,
        "ALERT",
        &message,
        Some(src_ip),
        Some(&primary.name),
        Some(dst_port),
        Some(seconds),
    )
}

/// The line for hits folded by `alertgate`. An ALERT like any other to the
/// SIEM, with the number inside the message for the same reason as `also`.
pub fn repeat_line(
    timestamp: &str,
    matched: &[&Rule],
    src_ip: &str,
    dst_port: u16,
    count: u64,
    mixed: bool,
) -> String {
    let primary = matched[0];
    let kinds = if mixed { " of several kinds" } else { "" };
    let message = format!(
        "Detected {}{} from {src_ip}:{dst_port}, {count} more{kinds} since the last line",
        primary.name,
        also(matched)
    );
    log_line(
        timestamp,
        "ALERT",
        &message,
        Some(src_ip),
        Some(&primary.name),
        Some(dst_port),
        None,
    )
}

/// The `ips_detection` message for the SIEM collector.
pub fn siem_message(
    matched: &[&Rule],
    src_ip: &str,
    dst_port: u16,
    payload: Option<&str>,
    blocked: bool,
    response_time_s: Option<f64>,
) -> Value {
    let primary = matched[0];
    let mut message = json!({
        "kind": "ips_detection",
        "rule": {"name": primary.name, "pattern": primary.pattern, "ports": primary.ports},
        "src_ip": src_ip,
        "dst_port": dst_port,
        "blocked": blocked,
    });
    let obj = message.as_object_mut().expect("object literal");
    if let Some(p) = payload {
        let capped: String = p.chars().take(MAX_SIEM_PAYLOAD_CHARS).collect();
        obj.insert("payload".into(), Value::String(capped));
    }
    if let Some(t) = response_time_s {
        obj.insert("response_time_s".into(), json!(t));
    }
    if matched.len() > 1 {
        let also: Vec<&str> = matched[1..].iter().map(|r| r.name.as_str()).collect();
        obj.insert("also_matched".into(), json!(also));
    }
    message
}

/// One inspected payload, as `ipsd replay --events` writes it and `ips-eval` scores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvalEvent {
    pub blockable: bool,
    pub dst_port: u16,
    pub rules: Vec<String>,
    pub src_ip: String,
    pub src_port: u16,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str) -> Rule {
        Rule {
            name: name.into(),
            pattern: "x".into(),
            ports: vec![80],
            action: None,
            severity: None,
            rule_id: None,
        }
    }

    #[test]
    fn alert_line_is_what_the_siem_parses() {
        let (a, b, c) = (rule("SQL Injection"), rule("XSS"), rule("Scanner"));
        let line = alert_line(
            "2026-12-14 10:00:00.123",
            &[&a, &b, &c],
            "192.0.2.9",
            80,
            0.000_421,
        );
        assert_eq!(
            line,
            "[2026-12-14 10:00:00.123] [ALERT] Detected SQL Injection (also: XSS; Scanner) from \
             192.0.2.9:80 in 0.42ms | SRC_IP: 192.0.2.9 | ATTACK: SQL Injection | PORT: 80 | \
             RESPONSE_TIME: 0.42ms"
        );
    }

    #[test]
    fn siem_message_names_the_other_rules() {
        let m = siem_message(&[&rule("A"), &rule("B")], "192.0.2.9", 80, None, true, None);
        assert_eq!(m["also_matched"], serde_json::json!(["B"]));
        assert_eq!(m["blocked"], true);
    }

    #[test]
    fn siem_message_caps_payload_by_characters() {
        let a = rule("A");
        let long = "é".repeat(3000);
        let m = siem_message(&[&a], "192.0.2.9", 80, Some(&long), false, Some(0.001));
        assert_eq!(m["payload"].as_str().unwrap().chars().count(), 2048);
        assert_eq!(m["kind"], "ips_detection");
        assert!(m.get("also_matched").is_none());
    }
}

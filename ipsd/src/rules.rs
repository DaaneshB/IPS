//! rules.json: loading, validation and port aliases, as
//! `Configurations.config.load_rules` / `parse_extra_ports` /
//! `apply_extra_ports` do them. Error texts match the Python sensor's.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub name: String,
    pub pattern: String,
    pub ports: Vec<u16>,
    /// "block" or "alert". Absent in a rules.json from before the field
    /// existed, which keeps the old behaviour: block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
}

impl Rule {
    pub fn may_block(&self) -> bool {
        self.action.as_deref().unwrap_or("block") == "block"
    }
}

fn refuse(msg: String) -> anyhow::Error {
    anyhow::anyhow!("IPS refusing to start: {msg}")
}

/// Load and validate. Mirrors the Python checks one for one.
pub fn load_rules(path: &Path) -> anyhow::Result<Vec<Rule>> {
    let shown = path.display();
    // Not found is the Python sensor's refusal, word for word. Any other
    // failure (permissions, a directory) says what it was: Python raises it
    // as-is, and "not found" for a file that is there sends the reader the
    // wrong way.
    let text = std::fs::read_to_string(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => refuse(format!("rules file not found at {shown}")),
        _ => refuse(format!("cannot read rules file {shown}: {e}")),
    })?;
    let value: Value =
        serde_json::from_str(&text).map_err(|e| refuse(format!("invalid JSON in {shown}: {e}")))?;
    parse_rules(value, &shown.to_string())
}

pub fn parse_rules(value: Value, shown: &str) -> anyhow::Result<Vec<Rule>> {
    // Python checks `if not rules` and then iterates whatever it got, so a
    // non-empty object or string fails as "rule #0 is not an object".
    let items = match value {
        Value::Array(items) if !items.is_empty() => items,
        Value::Array(_) | Value::Null | Value::Bool(false) => {
            return Err(refuse(format!("{shown} contains no signatures")))
        }
        Value::Object(ref m) if m.is_empty() => {
            return Err(refuse(format!("{shown} contains no signatures")))
        }
        Value::String(ref s) if s.is_empty() => {
            return Err(refuse(format!("{shown} contains no signatures")))
        }
        _ => return Err(refuse("rule #0 is not an object".to_string())),
    };
    let mut rules = Vec::with_capacity(items.len());
    for (idx, item) in items.into_iter().enumerate() {
        let Value::Object(map) = &item else {
            return Err(refuse(format!("rule #{idx} is not an object")));
        };
        let mut missing: Vec<&str> = ["name", "pattern", "ports"]
            .into_iter()
            .filter(|k| !map.contains_key(*k))
            .collect();
        if !missing.is_empty() {
            missing.sort();
            let list: Vec<String> = missing.iter().map(|m| format!("'{m}'")).collect();
            return Err(refuse(format!(
                "rule #{idx} missing keys [{}]",
                list.join(", ")
            )));
        }
        let name = map["name"].as_str().unwrap_or_default().to_string();
        if map["pattern"].as_str().map_or(true, str::is_empty) {
            return Err(refuse(format!("rule '{name}' has an empty pattern")));
        }
        if map["ports"].as_array().map_or(true, Vec::is_empty) {
            return Err(refuse(format!("rule '{name}' has no ports")));
        }
        // Absent means block, as before the field existed. Anything else
        // unknown used to mean alert, so `"Block"` quietly never blocked.
        match map.get("action") {
            None | Some(Value::Null) => {}
            Some(Value::String(a)) if a == "block" || a == "alert" => {}
            Some(other) => {
                return Err(refuse(format!(
                    "rule '{name}' has action {other}, which is not block or alert"
                )))
            }
        }
        let rule: Rule = serde_json::from_value(item)
            .map_err(|e| refuse(format!("rule '{name}' is malformed: {e}")))?;
        rules.push(rule);
    }
    Ok(rules)
}

/// `IPS_EXTRA_PORTS`: `3000`, `3000:80`, comma-separated. A bare port
/// behaves like 80.
pub fn parse_extra_ports(spec: Option<&str>) -> anyhow::Result<Vec<(u16, u16)>> {
    let mut pairs = Vec::new();
    for entry in spec.unwrap_or("").split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (port_text, like_text) = match entry.split_once(':') {
            Some((p, l)) => (p, if l.is_empty() { "80" } else { l }),
            None => (entry, "80"),
        };
        let bad = || {
            refuse(format!(
                "IPS_EXTRA_PORTS entry {} is not a port or port:port pair (e.g. '3000' or '3000:80')",
                crate::pyfmt::repr(entry)
            ))
        };
        let port = crate::pyfmt::parse_int(port_text).ok_or_else(bad)?;
        let like = crate::pyfmt::parse_int(like_text).ok_or_else(bad)?;
        for value in [port, like] {
            if !(1..=65535).contains(&value) {
                return Err(refuse(format!(
                    "port {value} in IPS_EXTRA_PORTS entry {} is outside 1-65535",
                    crate::pyfmt::repr(entry)
                )));
            }
        }
        pairs.push((port as u16, like as u16));
    }
    Ok(pairs)
}

/// Aliased ports inherit their model port's rules. Returns (port, like,
/// rules extended) for the banner.
pub fn apply_extra_ports(
    rules: &mut [Rule],
    pairs: &[(u16, u16)],
) -> anyhow::Result<Vec<(u16, u16, usize)>> {
    let mut added = Vec::new();
    for &(port, like) in pairs {
        let matched: Vec<usize> = (0..rules.len())
            .filter(|&i| rules[i].ports.contains(&like))
            .collect();
        if matched.is_empty() {
            let mut covered: Vec<u16> =
                rules.iter().flat_map(|r| r.ports.iter().copied()).collect();
            covered.sort_unstable();
            covered.dedup();
            let covered: Vec<String> = covered.iter().map(u16::to_string).collect();
            return Err(refuse(format!(
                "IPS_EXTRA_PORTS maps {port} to {like}, but no signature covers port {like}.\n\
                 Nothing would ever match on {port}.\n\
                 Ports with signatures: {}",
                covered.join(", ")
            )));
        }
        for &i in &matched {
            if !rules[i].ports.contains(&port) {
                rules[i].ports.push(port);
            }
        }
        added.push((port, like, matched.len()));
    }
    Ok(added)
}

/// Every port any rule covers, aliases included.
pub fn monitored_ports(rules: &[Rule]) -> Vec<u16> {
    let mut ports: Vec<u16> = rules.iter().flat_map(|r| r.ports.iter().copied()).collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// The libpcap filter: inbound (`dst port`) only, as the Python sensor builds it.
pub fn build_bpf_filter(ports: &[u16]) -> String {
    if ports.is_empty() {
        return String::new();
    }
    let expr: Vec<String> = ports.iter().map(|p| format!("dst port {p}")).collect();
    format!("(tcp or udp) and ({})", expr.join(" or "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_like_python() {
        let e = parse_rules(
            json!([{"name": "x", "pattern": "", "ports": [80]}]),
            "r.json",
        );
        assert_eq!(
            e.unwrap_err().to_string(),
            "IPS refusing to start: rule 'x' has an empty pattern"
        );
        let e = parse_rules(json!([{"name": "x"}]), "r.json");
        assert_eq!(
            e.unwrap_err().to_string(),
            "IPS refusing to start: rule #0 missing keys ['pattern', 'ports']"
        );
    }

    #[test]
    fn an_unknown_action_is_refused() {
        for action in ["Block", "drop", ""] {
            let rule = json!([{"name": "x", "pattern": "y", "ports": [80], "action": action}]);
            assert_eq!(
                parse_rules(rule, "r.json").unwrap_err().to_string(),
                format!("IPS refusing to start: rule 'x' has action {action:?}, which is not block or alert")
            );
        }
    }

    #[test]
    fn extra_ports() {
        assert_eq!(
            parse_extra_ports(Some("3000, 5433:5432")).unwrap(),
            vec![(3000, 80), (5433, 5432)]
        );
        assert!(parse_extra_ports(Some("70000")).is_err());
        let mut rules = vec![Rule {
            name: "a".into(),
            pattern: "p".into(),
            ports: vec![80],
            action: None,
            severity: None,
            rule_id: None,
        }];
        apply_extra_ports(&mut rules, &[(3000, 80)]).unwrap();
        assert_eq!(rules[0].ports, vec![80, 3000]);
        assert!(apply_extra_ports(&mut rules, &[(9, 21)]).is_err());
    }
}

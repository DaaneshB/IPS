//! The `IPS_*` environment variables, read with the Python sensor's
//! defaults, validation and error texts (Configurations/config.py), in the
//! same order -- so the first complaint about a bad environment is the same
//! complaint from either sensor. `ipsd config --dump` prints the result as
//! JSON; tests/test_rust_parity.py compares it with Python's for a table of
//! environments.

use crate::pyfmt::{parse_float, parse_int, repr, repr_tuple};
use crate::rules::{self, Rule};
use ipnet::{IpNet, Ipv4Net};
use serde::Serialize;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Component, Path, PathBuf};

/// Lookup for one environment variable. A closure rather than std::env so
/// tests can pass a table.
pub type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

#[derive(Debug, Clone, Serialize)]
pub struct Config {
    pub interface_override: Option<String>,
    pub log_file: String,
    pub mode: String,
    pub confirm_block: bool,
    pub threshold_count: u32,
    pub threshold_window_seconds: u32,
    pub allowed_nets: Vec<String>,
    pub heartbeat_seconds: f64,
    pub block_timeout_seconds: i64,
    pub block_max: i64,
    pub conntrack_check: String,
    pub decode_payloads: bool,
    pub firewall: String,
    pub num_workers: i64,
    pub queue_maxsize: i64,
    pub extra_ports: Vec<(u16, u16, usize)>,
    pub monitored_ports: Vec<u16>,
    pub bpf_filter: String,
    pub siem_emit: bool,
    pub siem_host: String,
    pub siem_port: String,
    #[serde(skip)]
    pub rules: Vec<Rule>,
    #[serde(skip)]
    pub allowed: Vec<IpNet>,
    /// IPS_ALLOWED_IPS named at least one address (the built-in loopback
    /// entries and the SSH peer do not count). Block mode on a live interface refuses without.
    #[serde(skip)]
    pub operator_allowlist: bool,
}

fn choice(env: Env, name: &str, default: &str, choices: &[&str]) -> anyhow::Result<String> {
    let value = env(name)
        .unwrap_or_else(|| default.to_string())
        .trim()
        .to_lowercase();
    if !choices.contains(&value.as_str()) {
        anyhow::bail!(
            "{name}={} is not one of {}",
            repr(&value),
            repr_tuple(choices)
        );
    }
    Ok(value)
}

/// The longest that ipset takes, in seconds: 24 days.
const MAX_BLOCK_TIMEOUT: i64 = 2_147_483;

fn env_int(env: Env, name: &str, default: i64, minimum: i64) -> anyhow::Result<i64> {
    let raw = env(name).unwrap_or_else(|| default.to_string());
    let value = parse_int(&raw)
        .ok_or_else(|| anyhow::anyhow!("{name}={} is not an integer", repr(&raw)))?;
    if value < minimum {
        anyhow::bail!("{name}={value} must be at least {minimum}");
    }
    Ok(value)
}

fn env_seconds(env: Env, name: &str, default: &str) -> anyhow::Result<f64> {
    let raw = env(name).unwrap_or_else(|| default.to_string());
    let value = parse_float(&raw)
        .ok_or_else(|| anyhow::anyhow!("{name}={} is not a number", repr(&raw)))?;
    if !value.is_finite() || value < 0.0 {
        anyhow::bail!("{name}={} must be a finite number >= 0", repr(&raw));
    }
    Ok(value)
}

/// `::ffff:192.0.2.0/120` names the IPv4 network 192.0.2.0/24, and IPv4
/// packets carry IPv4 addresses.
fn unmapped(net: IpNet) -> IpNet {
    if let IpNet::V6(v6) = net {
        if let (Some(v4), true) = (v6.addr().to_ipv4_mapped(), v6.prefix_len() >= 96) {
            return Ipv4Net::new(v4, v6.prefix_len() - 96).map_or(net, IpNet::V4);
        }
    }
    net
}

/// `ipaddress.ip_network(entry, strict=False)`, including the
/// address/netmask and address/hostmask forms Python accepts.
pub fn parse_network(entry: &str) -> Option<IpNet> {
    if let Ok(net) = entry.parse::<IpNet>() {
        return Some(net.trunc());
    }
    if let Ok(addr) = entry.parse::<IpAddr>() {
        return Some(IpNet::from(addr));
    }
    let (addr, mask) = entry.split_once('/')?;
    let addr: Ipv4Addr = addr.parse().ok()?;
    let mask: Ipv4Addr = mask.parse().ok()?;
    let bits = u32::from(mask);
    let prefix = if bits.leading_ones() + bits.trailing_zeros() == 32 {
        bits.leading_ones()
    } else if bits.leading_zeros() + bits.trailing_ones() == 32 {
        bits.leading_zeros() // a hostmask, e.g. 0.0.0.255
    } else {
        return None;
    };
    Some(IpNet::V4(Ipv4Net::new(addr, prefix as u8).ok()?.trunc()))
}

/// `os.path.abspath`: absolute and lexically normalised, without touching
/// the filesystem.
fn abspath(p: &str) -> String {
    let path = Path::new(p);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    let mut out = PathBuf::new();
    for c in joined.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out.display().to_string()
}

impl Config {
    /// Read everything, in the Python module's order.
    pub fn from_env(env: Env, rules_path: &Path) -> anyhow::Result<Config> {
        let interface_override = env("IPS_INTERFACE").filter(|s| !s.is_empty());
        let log_file = abspath(&env("IPS_LOG_FILE").unwrap_or_else(|| "ips_events.log".into()));

        let mode = env("IPS_MODE")
            .unwrap_or_else(|| "alert".into())
            .trim()
            .to_lowercase();
        if mode != "block" && mode != "alert" {
            anyhow::bail!(
                "IPS_MODE={} is not one of ('block', 'alert'). Refusing to start rather than \
                 guessing which response you meant.",
                repr(&mode)
            );
        }
        let confirm_block = matches!(
            env("IPS_CONFIRM_BLOCK").unwrap_or_default().trim(),
            "1" | "yes" | "true"
        );

        // Python keeps these in a set, so an order-dependent error message
        // could name a different bad entry; sorted here, and the parity test
        // compares the message only when there is one bad entry.
        // `_NEVER_BLOCK | {entries}`: loopback is always in the set.
        let mut entries: BTreeSet<String> = env("IPS_ALLOWED_IPS")
            .unwrap_or_default()
            .split(',')
            .map(|e| e.trim().to_string())
            .filter(|e| !e.is_empty())
            .collect();
        let operator_allowlist = !entries.is_empty();
        entries.extend(["127.0.0.1", "::1", "localhost"].map(String::from));
        // The SSH session this sensor was started from is allowlisted when
        // SSH_CLIENT is set (config._ssh_peer): being firewalled off by your own IPS is the
        // likeliest way to lose a remote box.
        if let Some(peer) = env("SSH_CLIENT")
            .and_then(|v| v.split_whitespace().next().map(String::from))
            .and_then(|p| p.parse::<IpAddr>().ok())
        {
            entries.insert(peer.to_string());
        }
        let mut allowed: Vec<IpNet> = vec!["127.0.0.0/8".parse()?, "::1/128".parse()?];
        for entry in &entries {
            if entry == "localhost" {
                continue;
            }
            let net = parse_network(entry).ok_or_else(|| {
                anyhow::anyhow!(
                    "IPS_ALLOWED_IPS entry {} is not an IP address or CIDR network. Refusing to \
                     start with an allowlist that would not protect what it names.",
                    repr(entry)
                )
            })?;
            allowed.push(unmapped(net));
        }
        let mut allowed_nets: Vec<String> = allowed.iter().map(|n| n.to_string()).collect();
        allowed_nets.sort();
        allowed_nets.dedup();

        let heartbeat_seconds = env_seconds(env, "IPS_HEARTBEAT_SECONDS", "10")?;
        let block_timeout_seconds = env_int(env, "IPS_BLOCK_TIMEOUT", 86400, 1)?;
        if block_timeout_seconds > MAX_BLOCK_TIMEOUT {
            anyhow::bail!(
                "IPS_BLOCK_TIMEOUT={block_timeout_seconds} must be at most {MAX_BLOCK_TIMEOUT}"
            );
        }
        let block_max = env_int(env, "IPS_BLOCK_MAX", 65536, 1)?;
        let conntrack_check = choice(env, "IPS_CONNTRACK_CHECK", "auto", &["auto", "on", "off"])?;
        let decode_payloads = env("IPS_DECODE_PAYLOADS").as_deref() != Some("0");
        let firewall = choice(
            env,
            "IPS_FIREWALL",
            "ipset",
            &["iptables", "ipset", "nftables"],
        )?;
        let num_workers = env_int(env, "IPS_NUM_WORKERS", 1, 1)?;
        let queue_maxsize = env_int(env, "IPS_QUEUE_MAXSIZE", 10000, 1)?;

        // A bad port used to turn the feed off without a word, which looks
        // the same as a quiet network.
        let siem_emit = env("IPS_SIEM_EMIT").as_deref() != Some("0");
        let siem_port = env("SOC_INGEST_PORT").unwrap_or_else(|| "5140".into());
        let digits = !siem_port.is_empty() && siem_port.bytes().all(|b| b.is_ascii_digit());
        if siem_emit && !(digits && siem_port.parse::<u16>().is_ok_and(|p| p > 0)) {
            anyhow::bail!(
                "SOC_INGEST_PORT={} is not a port (1-65535). Set IPS_SIEM_EMIT=0 to run without \
                 the SIEM.",
                repr(&siem_port)
            );
        }

        let mut rules = rules::load_rules(rules_path)?;
        let pairs = rules::parse_extra_ports(env("IPS_EXTRA_PORTS").as_deref())?;
        let extra_ports = rules::apply_extra_ports(&mut rules, &pairs)?;
        let monitored_ports = rules::monitored_ports(&rules);
        let bpf_filter = rules::build_bpf_filter(&monitored_ports);

        Ok(Config {
            interface_override,
            log_file,
            mode,
            confirm_block,
            threshold_count: 5,
            threshold_window_seconds: 60,
            allowed_nets,
            heartbeat_seconds,
            block_timeout_seconds,
            block_max,
            conntrack_check,
            decode_payloads,
            firewall,
            num_workers,
            queue_maxsize,
            extra_ports,
            monitored_ports,
            bpf_filter,
            siem_emit,
            siem_host: env("SOC_INGEST_HOST").unwrap_or_else(|| "127.0.0.1".into()),
            siem_port,
            rules,
            allowed,
            operator_allowlist,
        })
    }

    pub fn is_allowed(&self, ip: &str) -> bool {
        match ip.parse::<IpAddr>() {
            Ok(addr) => self.allowed.iter().any(|n| n.contains(&addr)),
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_like_python() {
        let n = |s: &str| parse_network(s).map(|n| n.to_string());
        assert_eq!(n("1.2.3.4/255.255.255.0").as_deref(), Some("1.2.3.0/24"));
        assert_eq!(n("1.2.3.4/0.0.0.255").as_deref(), Some("1.2.3.0/24"));
        assert_eq!(n("198.51.100.7/24").as_deref(), Some("198.51.100.0/24"));
        assert_eq!(n("2001:db8::1/32").as_deref(), Some("2001:db8::/32"));
        assert_eq!(n("1.2.3.4").as_deref(), Some("1.2.3.4/32"));
        assert_eq!(n(" 1.2.3.4"), None);
        assert_eq!(n("1.2.3.4/255.0.255.0"), None);
    }
}

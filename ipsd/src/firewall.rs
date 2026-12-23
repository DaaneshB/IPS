//! Firewall commands, ported from `Handling.post_detection`: the same
//! commands for blocking, checking, listing and removing, the same rule
//! comment, the same parsing of what the firewall reports back. Building a
//! command and parsing output are pure functions, tested without a
//! firewall; running one goes through a [`Runner`], which tests replace.
//!
//! Backends: ipset (Linux default, one hash:ip set per address family with a
//! kernel-side timeout), iptables/ip6tables (`IPS_FIREWALL=iptables`), and
//! netsh on Windows. A netsh rule survives a reboot; see the README before
//! blocking on Windows.

use std::io::{self, Read};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Stamped on every rule this IPS installs, so its own rules can be told
/// apart from the operator's (`list` and `unblock --all` touch only these).
pub const RULE_COMMENT: &str = "IPS Block";
pub const IPSET_V4: &str = "ips-block";
pub const IPSET_V6: &str = "ips-block6";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Iptables,
    Ipset,
    Netsh,
}

impl Backend {
    /// netsh on Windows whatever IPS_FIREWALL says, as in the Python sensor.
    pub fn from_config(firewall: &str) -> Backend {
        if cfg!(windows) {
            Backend::Netsh
        } else if firewall == "ipset" {
            Backend::Ipset
        } else {
            Backend::Iptables
        }
    }

    /// Every backend that may hold a block, this one first. A block outlives
    /// the setting that made it, so `list` and `unblock` read both.
    pub fn and_others(self) -> Vec<Backend> {
        match self {
            Backend::Netsh => vec![Backend::Netsh],
            Backend::Ipset => vec![Backend::Ipset, Backend::Iptables],
            Backend::Iptables => vec![Backend::Iptables, Backend::Ipset],
        }
    }
}

pub fn is_v6(ip: &str) -> bool {
    ip.contains(':')
}

fn s(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|p| p.to_string()).collect()
}

fn iptables(ip: &str) -> &'static str {
    if is_v6(ip) {
        "ip6tables"
    } else {
        "iptables"
    }
}

pub fn set_name(ip: &str) -> &'static str {
    if is_v6(ip) {
        IPSET_V6
    } else {
        IPSET_V4
    }
}

fn rule_name(ip: &str) -> String {
    format!("IPS Block {ip}")
}

/// Shared by -I, -C and -D so they cannot drift: `-D` matches the whole
/// rule, comment included.
fn rule_spec(ip: &str) -> Vec<String> {
    s(&[
        "INPUT",
        "-s",
        ip,
        "-j",
        "DROP",
        "-m",
        "comment",
        "--comment",
        RULE_COMMENT,
    ])
}

pub fn block_command(b: Backend, ip: &str) -> Vec<String> {
    match b {
        Backend::Netsh => vec![
            "netsh".into(),
            "advfirewall".into(),
            "firewall".into(),
            "add".into(),
            "rule".into(),
            format!("name={}", rule_name(ip)),
            "dir=in".into(),
            "action=block".into(),
            format!("remoteip={ip}"),
        ],
        Backend::Ipset => s(&["ipset", "add", set_name(ip), ip, "-exist"]),
        Backend::Iptables => {
            let spec = rule_spec(ip);
            let mut cmd = vec![
                iptables(ip).to_string(),
                "-I".into(),
                spec[0].clone(),
                "1".into(),
            ];
            cmd.extend_from_slice(&spec[1..]);
            cmd
        }
    }
}

pub fn check_command(b: Backend, ip: &str) -> Vec<String> {
    match b {
        Backend::Netsh => {
            vec![
                "netsh".into(),
                "advfirewall".into(),
                "firewall".into(),
                "show".into(),
                "rule".into(),
                format!("name={}", rule_name(ip)),
            ]
        }
        Backend::Ipset => s(&["ipset", "test", set_name(ip), ip]),
        Backend::Iptables => {
            let mut cmd = vec![iptables(ip).to_string(), "-C".into()];
            cmd.extend(rule_spec(ip));
            cmd
        }
    }
}

pub fn unblock_command(b: Backend, ip: &str) -> Vec<String> {
    match b {
        Backend::Netsh => vec![
            "netsh".into(),
            "advfirewall".into(),
            "firewall".into(),
            "delete".into(),
            "rule".into(),
            format!("name={}", rule_name(ip)),
        ],
        Backend::Ipset => s(&["ipset", "del", set_name(ip), ip]),
        Backend::Iptables => {
            let mut cmd = vec![iptables(ip).to_string(), "-D".into()];
            cmd.extend(rule_spec(ip));
            cmd
        }
    }
}

/// `198.51.100.4/32`, as iptables prints it, without the full-length prefix.
fn host(address: &str) -> &str {
    let full = if is_v6(address) { "/128" } else { "/32" };
    address.strip_suffix(full).unwrap_or(address)
}

/// The removal for every backend that may hold the block, `b` first. A
/// network goes to iptables only: the sets hold single addresses, and `ipset
/// del` with a prefix removes every member inside it.
pub fn unblock_commands(b: Backend, ip: &str) -> Vec<Vec<String>> {
    b.and_others()
        .into_iter()
        .filter(|b| *b != Backend::Ipset || !host(ip).contains('/'))
        .map(|b| match b {
            Backend::Ipset => unblock_command(b, host(ip)),
            _ => unblock_command(b, ip),
        })
        .collect()
}

/// One backend's listings. The first is required; the other (the IPv6 table,
/// the IPv6 set) may be absent and is skipped if so.
pub fn list_commands(b: Backend) -> Vec<Vec<String>> {
    match b {
        Backend::Netsh => vec![s(&[
            "netsh",
            "advfirewall",
            "firewall",
            "show",
            "rule",
            "name=all",
        ])],
        Backend::Ipset => vec![
            s(&["ipset", "list", IPSET_V4]),
            s(&["ipset", "list", IPSET_V6]),
        ],
        Backend::Iptables => vec![
            s(&["iptables", "-S", "INPUT"]),
            s(&["ip6tables", "-S", "INPUT"]),
        ],
    }
}

/// The ipset backend's one-time setup per family: create the set, then the
/// single DROP rule that consults it -- checked first, inserted if missing.
pub fn ipset_setup_commands(ip: &str, timeout: i64, maxelem: i64) -> [Vec<String>; 3] {
    let name = set_name(ip);
    let family = if is_v6(ip) { "inet6" } else { "inet" };
    let create = vec![
        "ipset".into(),
        "create".into(),
        name.into(),
        "hash:ip".into(),
        "family".into(),
        family.into(),
        "timeout".into(),
        timeout.to_string(),
        "maxelem".into(),
        maxelem.to_string(),
        "-exist".into(),
    ];
    let rule = s(&[
        "INPUT",
        "-m",
        "set",
        "--match-set",
        name,
        "src",
        "-j",
        "DROP",
        "-m",
        "comment",
        "--comment",
        RULE_COMMENT,
    ]);
    let mut check = vec![iptables(ip).to_string(), "-C".into()];
    check.extend(rule.iter().cloned());
    let mut insert = vec![
        iptables(ip).to_string(),
        "-I".into(),
        "INPUT".into(),
        "1".into(),
    ];
    insert.extend(rule[1..].iter().cloned());
    [create, check, insert]
}

/// Addresses this IPS blocked, read back from the firewall's own output.
pub fn parse_blocked(output: &str, netsh: bool) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut add = |a: &str| {
        if !a.is_empty() && !found.iter().any(|f| f == a) {
            found.push(a.to_string());
        }
    };
    if let Some((_, members)) = output.split_once("Members:") {
        for line in members.lines() {
            if let Some(first) = line.split_whitespace().next() {
                add(first);
            }
        }
        return found;
    }
    if netsh {
        for line in output.lines() {
            if let Some((_, rest)) = line.split_once("IPS Block ") {
                add(rest.trim());
            }
        }
        return found;
    }
    for line in output.lines() {
        // The comment is required: it is what keeps `--all` off the
        // operator's own DROP rules.
        if !line.contains(RULE_COMMENT) {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if !parts.contains(&"DROP") {
            continue;
        }
        if let Some(i) = parts.iter().position(|p| *p == "-s") {
            if let Some(addr) = parts.get(i + 1) {
                add(addr); // prefix kept: "/8" must survive for -D to match
            }
        }
    }
    found
}

/// `conntrack -L` for the flow that carried the detection. Mirrors
/// `post_detection.conntrack_command`: without the ports, any flow from the
/// address counted, and the operator's own address always has one, so
/// spoofed ACKs "from" it could get the operator firewalled off the box.
pub fn conntrack_command(ip: &str, src_port: Option<u16>, dst_port: Option<u16>) -> Vec<String> {
    let mut cmd = if is_v6(ip) {
        s(&["conntrack", "-L", "-f", "ipv6", "-p", "tcp", "-s", ip])
    } else {
        s(&["conntrack", "-L", "-p", "tcp", "-s", ip])
    };
    if let Some(p) = src_port {
        cmd.extend(["--sport".to_string(), p.to_string()]);
    }
    if let Some(p) = dst_port {
        cmd.extend(["--dport".to_string(), p.to_string()]);
    }
    cmd
}

/// conntrack TCP states that do not prove a completed handshake.
const PRE_HANDSHAKE: [&str; 4] = ["NONE", "SYN_SENT", "SYN_SENT2", "SYN_RECV"];

/// Whether `conntrack -L` output holds a TCP flow past the handshake. Any
/// later state counts, TIME_WAIT included (a short request is often over by
/// the time the blocker looks; so does CLOSE), but only with `[ASSURED]`: with
/// the default nf_conntrack_tcp_loose=1 a lone mid-stream ACK is picked up as
/// ESTABLISHED, so the state alone is not proof. The kernel's RST to a forged
/// ACK does not set ASSURED.
pub fn handshake_in(output: &str) -> bool {
    output.lines().any(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        parts.len() > 3
            && parts[0] == "tcp"
            && parts[3].chars().any(|c| c.is_alphabetic())
            && parts[3] == parts[3].to_uppercase()
            && !PRE_HANDSHAKE.contains(&parts[3])
            && parts.contains(&"[ASSURED]")
    })
}

/// Text in a failed removal that means "there was nothing to remove".
pub fn means_absent(text: &str) -> bool {
    let t = text.to_lowercase();
    [
        "no rules match",
        "does a matching rule exist",
        "it's not added",
        "does not exist",
    ]
    .iter()
    .any(|m| t.contains(m))
}

#[derive(Debug, Clone, Default)]
pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Runs a command. Replaced in tests so nothing touches a real firewall.
pub trait Runner: Send + Sync {
    fn run(&self, cmd: &[String], timeout: Duration) -> io::Result<Output>;
}

pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&self, cmd: &[String], timeout: Duration) -> io::Result<Output> {
        let mut child = Command::new(&cmd[0])
            .args(&cmd[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        // Read both pipes on their own threads: a listing longer than the
        // pipe buffer would otherwise block the child and look like a hang.
        let mut out = child.stdout.take().expect("piped");
        let mut err = child.stderr.take().expect("piped");
        let t_out = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = out.read_to_end(&mut b);
            b
        });
        let t_err = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = err.read_to_end(&mut b);
            b
        });
        let start = Instant::now();
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if start.elapsed() >= timeout {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{} timed out", cmd[0]),
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        Ok(Output {
            code: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&t_out.join().unwrap_or_default()).into_owned(),
            stderr: String::from_utf8_lossy(&t_err.join().unwrap_or_default()).into_owned(),
        })
    }
}

const LIST_TIMEOUT: Duration = Duration::from_secs(10);

/// Addresses currently blocked by rules this IPS installed, in any backend.
///
/// A set that was never created is empty, and a tool that is not installed
/// cannot be holding a block. Anything else that stops a required listing is
/// an error, and so is finding no firewall tool at all.
pub fn list_blocked(b: Backend, runner: &dyn Runner) -> Result<Vec<String>, String> {
    let mut found: Vec<String> = Vec::new();
    let mut looked = false;
    let mut missing = String::new();
    let commands = b
        .and_others()
        .into_iter()
        .flat_map(|b| list_commands(b).into_iter().enumerate());
    for (i, cmd) in commands {
        let out = match runner.run(&cmd, LIST_TIMEOUT) {
            Ok(o) => o,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing = format!("{}: {e}", cmd[0]);
                continue;
            }
            Err(e) if i == 0 => return Err(format!("could not read firewall rules: {e}")),
            Err(_) => continue,
        };
        looked |= out.code == 0 || i == 0;
        if out.code != 0 {
            if i == 0 && !means_absent(&format!("{}{}", out.stderr, out.stdout)) {
                let why = if out.stderr.trim().is_empty() {
                    &out.stdout
                } else {
                    &out.stderr
                };
                return Err(format!(
                    "could not read firewall rules (exit {}): {}",
                    out.code,
                    why.trim()
                ));
            }
            continue;
        }
        for a in parse_blocked(&out.stdout, b == Backend::Netsh) {
            if !found.iter().any(|f| host(f) == host(&a)) {
                found.push(a);
            }
        }
    }
    if !looked {
        return Err(format!("could not read firewall rules: {missing}"));
    }
    Ok(found)
}

/// Remove one block from whichever backend holds it. Ok(true): a rule went
/// away; Ok(false): there was none.
pub fn unblock(b: Backend, ip: &str, runner: &dyn Runner) -> Result<bool, String> {
    let mut removed = false;
    let mut looked = false;
    let mut missing = String::new();
    for cmd in unblock_commands(b, ip) {
        let out = match runner.run(&cmd, LIST_TIMEOUT) {
            Ok(o) => o,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing = format!("{}: {e}", cmd[0]);
                continue;
            }
            Err(e) => return Err(format!("could not remove the rule: {e}")),
        };
        looked = true;
        if out.code == 0 {
            removed = true;
        } else if !means_absent(&format!("{}{}", out.stderr, out.stdout)) {
            let why = if out.stderr.trim().is_empty() {
                &out.stdout
            } else {
                &out.stderr
            };
            return Err(format!(
                "failed to remove the rule for {ip} (exit {}): {}",
                out.code,
                why.trim()
            ));
        }
    }
    if !looked {
        return Err(format!("could not remove the rule: {missing}"));
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_match_the_python_sensor() {
        assert_eq!(
            block_command(Backend::Iptables, "198.51.100.4").join(" "),
            "iptables -I INPUT 1 -s 198.51.100.4 -j DROP -m comment --comment IPS Block"
        );
        assert_eq!(
            unblock_command(Backend::Iptables, "2001:db8::4").join(" "),
            "ip6tables -D INPUT -s 2001:db8::4 -j DROP -m comment --comment IPS Block"
        );
        assert_eq!(
            block_command(Backend::Ipset, "2001:db8::4").join(" "),
            "ipset add ips-block6 2001:db8::4 -exist"
        );
        assert_eq!(
            check_command(Backend::Ipset, "192.0.2.4").join(" "),
            "ipset test ips-block 192.0.2.4"
        );
        assert_eq!(
            block_command(Backend::Netsh, "192.0.2.4"),
            s(&[
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=IPS Block 192.0.2.4",
                "dir=in",
                "action=block",
                "remoteip=192.0.2.4"
            ])
        );
        let [create, check, insert] = ipset_setup_commands("192.0.2.4", 3600, 100);
        assert_eq!(
            create.join(" "),
            "ipset create ips-block hash:ip family inet timeout 3600 maxelem 100 -exist"
        );
        assert_eq!(check.join(" "), "iptables -C INPUT -m set --match-set ips-block src -j DROP -m comment --comment IPS Block");
        assert_eq!(insert.join(" "), "iptables -I INPUT 1 -m set --match-set ips-block src -j DROP -m comment --comment IPS Block");
        assert_eq!(
            conntrack_command("2001:db8::4", None, None).join(" "),
            "conntrack -L -f ipv6 -p tcp -s 2001:db8::4"
        );
        assert_eq!(
            conntrack_command("192.0.2.4", Some(40000), Some(80)).join(" "),
            "conntrack -L -p tcp -s 192.0.2.4 --sport 40000 --dport 80"
        );
    }

    /// Answers by program name; a program not listed is not installed.
    struct Fake(Vec<(&'static str, i32, &'static str)>);

    impl Runner for Fake {
        fn run(&self, cmd: &[String], _: Duration) -> io::Result<Output> {
            let hit = self.0.iter().find(|(tool, _, _)| *tool == cmd[0]);
            let (_, code, text) = hit.ok_or(io::ErrorKind::NotFound)?;
            Ok(Output {
                code: *code,
                stdout: text.to_string(),
                stderr: String::new(),
            })
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn a_block_made_by_the_other_backend_is_still_found_and_removed() {
        const RULE: &str =
            "-A INPUT -s 198.51.100.4/32 -m comment --comment \"IPS Block\" -j DROP\n";
        const NO_SET: &str = "The set with the given name does not exist";
        let old = Fake(vec![("ipset", 1, NO_SET), ("iptables", 0, RULE)]);
        assert_eq!(
            list_blocked(Backend::Ipset, &old).unwrap(),
            ["198.51.100.4/32"]
        );
        assert_eq!(unblock(Backend::Ipset, "198.51.100.4", &old), Ok(true));
        // No ipset installed at all: the same answer.
        let no_ipset = Fake(vec![("iptables", 0, RULE)]);
        assert_eq!(list_blocked(Backend::Ipset, &no_ipset).unwrap().len(), 1);
        // Nothing ever blocked is an empty list; no firewall tool is an error.
        let clean = Fake(vec![("ipset", 1, NO_SET), ("iptables", 0, "")]);
        assert!(list_blocked(Backend::Ipset, &clean).unwrap().is_empty());
        assert!(list_blocked(Backend::Ipset, &Fake(vec![])).is_err());
        // A network is never handed to `ipset del`.
        assert_eq!(unblock_commands(Backend::Ipset, "198.51.100.0/24").len(), 1);
        assert_eq!(
            unblock_commands(Backend::Ipset, "198.51.100.4/32")[0],
            s(&["ipset", "del", IPSET_V4, "198.51.100.4"])
        );
        // "Could not look" is never "nothing there".
        let denied = Fake(vec![
            ("ipset", 1, "Kernel error: Operation not permitted"),
            ("iptables", 0, ""),
        ]);
        assert!(list_blocked(Backend::Ipset, &denied).is_err());
        assert!(unblock(Backend::Ipset, "198.51.100.4", &denied).is_err());
    }

    #[test]
    fn only_our_rules_are_listed() {
        let out = "-P INPUT ACCEPT\n\
                   -A INPUT -s 10.0.0.0/8 -j DROP\n\
                   -A INPUT -s 192.168.1.50/32 -j DROP -m comment --comment \"operator\"\n\
                   -A INPUT -s 198.51.100.4/32 -m comment --comment \"IPS Block\" -j DROP\n";
        assert_eq!(parse_blocked(out, false), vec!["198.51.100.4/32"]);
        let ipset = "Name: ips-block\nType: hash:ip\nMembers:\n192.0.2.4 timeout 86000\n198.51.100.9 timeout 5\n";
        assert_eq!(
            parse_blocked(ipset, false),
            vec!["192.0.2.4", "198.51.100.9"]
        );
        let netsh = "Rule Name:   IPS Block 198.51.100.4\n-----\nRule Name:  Other\n";
        assert_eq!(parse_blocked(netsh, true), vec!["198.51.100.4"]);
    }

    #[test]
    fn conntrack_states() {
        let est = "tcp      6 431999 ESTABLISHED src=192.0.2.9 dst=192.0.2.1 sport=1 dport=80 [ASSURED]\n";
        let tw = "tcp      6 100 TIME_WAIT src=192.0.2.9 dst=192.0.2.1 [ASSURED]\n";
        // A lone spoofed ACK picked up under nf_conntrack_tcp_loose=1.
        let loose =
            "tcp      6 300 ESTABLISHED src=192.0.2.9 dst=192.0.2.1 sport=1 dport=80 [UNREPLIED]\n";
        let rst = "tcp      6 9 CLOSE src=192.0.2.9 dst=192.0.2.1 sport=1 dport=80\n";
        let closed = "tcp      6 9 CLOSE src=192.0.2.9 dst=192.0.2.1 sport=1 dport=80 [ASSURED]\n";
        assert!(!handshake_in(loose));
        assert!(!handshake_in(rst));
        assert!(handshake_in(closed));
        let syn = "tcp      6 100 SYN_SENT src=192.0.2.9 dst=192.0.2.1\ntcp 6 50 SYN_RECV src=x\n";
        assert!(handshake_in(est));
        assert!(handshake_in(tw));
        assert!(!handshake_in(syn));
        assert!(!handshake_in(
            "conntrack v1.4.8 (conntrack-tools): 0 flow entries have been shown.\n"
        ));
    }
}

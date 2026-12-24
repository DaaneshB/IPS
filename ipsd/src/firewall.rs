//! Firewall commands, ported from `Handling.post_detection`: the same
//! commands for blocking, checking, listing and removing, the same rule
//! comment, the same parsing of what the firewall reports back. Building a
//! command and parsing output are pure functions, tested without a
//! firewall; running one goes through a [`Runner`], which tests replace.
//!
//! Backends: nftables (one table of ipsd's own, written in `nft.rs`; only
//! listing and removal are here), ipset (the default, one hash:ip set per
//! address family with a kernel-side timeout), iptables/ip6tables, and netsh
//! on Windows. A netsh rule survives a reboot; see the README before
//! blocking on Windows.

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Stamped on every rule this IPS installs, so its own rules can be told
/// apart from the operator's (`list` and `unblock --all` touch only these).
pub const RULE_COMMENT: &str = "IPS Block";
pub const IPSET_V4: &str = "ips-block";
pub const IPSET_V6: &str = "ips-block6";
/// The sets in the table `inet ipsd`.
pub const NFT_V4: &str = "ban4";
pub const NFT_V6: &str = "ban6";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Nftables,
    Iptables,
    Ipset,
    Netsh,
}

impl Backend {
    /// netsh on Windows whatever IPS_FIREWALL says, as in the Python sensor.
    pub fn from_config(firewall: &str) -> Backend {
        if cfg!(windows) {
            Backend::Netsh
        } else if firewall == "nftables" {
            Backend::Nftables
        } else if firewall == "ipset" {
            Backend::Ipset
        } else {
            Backend::Iptables
        }
    }

    /// Every backend that may hold a block, this one first. A block outlives
    /// the setting that made it, so `list` and `unblock` read them all.
    pub fn and_others(self) -> Vec<Backend> {
        use Backend::*;
        match self {
            Netsh => vec![Netsh],
            Nftables => vec![Nftables, Ipset, Iptables],
            Ipset => vec![Ipset, Nftables, Iptables],
            Iptables => vec![Iptables, Nftables, Ipset],
        }
    }

    /// Whether it holds single addresses only.
    fn is_set(self) -> bool {
        matches!(self, Backend::Nftables | Backend::Ipset)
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
        Backend::Nftables => unreachable!("nft.rs writes the nftables bans"),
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
        Backend::Nftables => unreachable!("nft.rs checks the nftables bans"),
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
        Backend::Nftables => {
            let set = if is_v6(ip) { NFT_V6 } else { NFT_V4 };
            let element = format!("{{ {ip} }}");
            s(&["nft", "delete", "element", "inet", "ipsd", set, &element])
        }
        Backend::Ipset => s(&["ipset", "del", set_name(ip), ip]),
        Backend::Iptables => {
            let mut cmd = vec![iptables(ip).to_string(), "-D".into()];
            cmd.extend(rule_spec(ip));
            cmd
        }
    }
}

/// `198.51.100.4/32`, as iptables prints it, without the full-length prefix.
pub fn host(address: &str) -> &str {
    let full = if is_v6(address) { "/128" } else { "/32" };
    address.strip_suffix(full).unwrap_or(address)
}

/// The removal for every backend that may hold the block, `b` first. A
/// network goes to iptables only: the sets hold single addresses, and `ipset
/// del` with a prefix removes every member inside it.
pub fn unblock_commands(b: Backend, ip: &str) -> Vec<Vec<String>> {
    b.and_others()
        .into_iter()
        .filter(|b| !b.is_set() || !host(ip).contains('/'))
        .map(|b| unblock_command(b, if b.is_set() { host(ip) } else { ip }))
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
        Backend::Nftables => [NFT_V4, NFT_V6]
            .iter()
            .map(|set| s(&["nft", "-j", "list", "set", "inet", "ipsd", set]))
            .collect(),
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

/// The members of one set, from `nft -j list set`, and how long each has left.
pub fn parse_nft(json: &str) -> Result<Vec<(IpAddr, Option<Duration>)>, String> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("cannot read nft's list: {e}"))?;
    let mut found = Vec::new();
    for part in v["nftables"].as_array().into_iter().flatten() {
        for e in part["set"]["elem"].as_array().into_iter().flatten() {
            // A bare address, or one wrapped together with its timeout.
            let ip = e.as_str().or_else(|| e["elem"]["val"].as_str());
            let ip = ip.and_then(|ip| ip.parse().ok());
            let ip = ip.ok_or_else(|| format!("cannot read nft's list: {e}"))?;
            let left = e["elem"]["expires"].as_u64().map(Duration::from_secs);
            found.push((ip, left));
        }
    }
    Ok(found)
}

/// Addresses this IPS blocked, read back from the firewall's own output.
pub fn parse_blocked(output: &str, netsh: bool) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |a: &str| {
        if !a.is_empty() && seen.insert(a.to_string()) {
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

/// One lookup of the exact connection that carried the detection. Without
/// the ports, any flow from the address counted, and the operator's own
/// address always has one, so spoofed ACKs "from" it could get the operator
/// firewalled off the box. The Python sensor asks with `-L`, which walks the
/// kernel's whole table.
pub fn conntrack_command(ip: &str, src_port: u16, dst: &str, dst_port: u16) -> Vec<String> {
    let (sport, dport) = (src_port.to_string(), dst_port.to_string());
    s(&[
        "conntrack",
        "-G",
        "-p",
        "tcp",
        "-s",
        ip,
        "-d",
        dst,
        "--sport",
        &sport,
        "--dport",
        &dport,
    ])
}

/// conntrack TCP states that do not prove a completed handshake.
///
/// CLOSE is one of them, ASSURED or not. A forger who sends a SYN and then
/// bare ACKs with guessed numbers gets the entry to ESTABLISHED and ASSURED
/// within some 70,000 packets, because conntrack accepts a wide window of
/// them; the host knows better and answers with a RST, which makes it CLOSE.
const PRE_HANDSHAKE: [&str; 5] = ["NONE", "SYN_SENT", "SYN_SENT2", "SYN_RECV", "CLOSE"];

/// Whether conntrack's output holds a TCP flow past the handshake. Any
/// later state counts, TIME_WAIT included (a short request is often over by
/// the time the blocker looks), but only with `[ASSURED]`: with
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

/// A tool's failure that means "there is nothing there": no such rule, set or
/// table, or a kernel without nftables, which cannot be holding a ban.
fn means_absent(tool: &str, out: &Output) -> bool {
    let t = format!("{}{}", out.stderr, out.stdout).to_lowercase();
    if tool == "nft" {
        return t.contains("no such file or directory") || t.contains("not supported");
    }
    [
        "no rules match",
        "does a matching rule exist",
        "it's not added",
        "does not exist",
        // ip6tables on a machine without IPv6.
        "address family not supported",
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
    /// Run it with `input` on its standard input.
    fn feed(&self, cmd: &[String], input: &str, timeout: Duration) -> io::Result<Output>;

    fn run(&self, cmd: &[String], timeout: Duration) -> io::Result<Output> {
        self.feed(cmd, "", timeout)
    }
}

pub struct SystemRunner;

impl Runner for SystemRunner {
    fn feed(&self, cmd: &[String], input: &str, timeout: Duration) -> io::Result<Output> {
        let mut child = Command::new(&cmd[0])
            .args(&cmd[1..])
            .stdin(if input.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            let input = input.to_string();
            std::thread::spawn(move || {
                let _ = stdin.write_all(input.as_bytes());
            });
        }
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
        // Most of them take a millisecond or two, and conntrack runs once
        // for every block, so look often at first.
        let mut pause = Duration::from_micros(200);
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
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_millis(5));
        };
        Ok(Output {
            code: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&t_out.join().unwrap_or_default()).into_owned(),
            stderr: String::from_utf8_lossy(&t_err.join().unwrap_or_default()).into_owned(),
        })
    }
}

const LIST_TIMEOUT: Duration = Duration::from_secs(10);

/// What `list_blocked` found, and what it could not read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub found: Vec<String>,
    /// Backends that may hold more.
    pub unread: Vec<String>,
}

/// Addresses currently blocked by rules this IPS installed, in any backend.
///
/// A set that was never created is empty, and a tool that is not installed
/// cannot be holding a block. Any other failure is reported beside what the
/// other backends hold. No firewall tool at all is an error.
pub fn list_blocked(b: Backend, runner: &dyn Runner) -> Result<Listing, String> {
    let mut list = Listing::default();
    let mut seen = HashSet::new();
    let mut missing = None;
    let mut looked = false;
    for held_by in b.and_others() {
        for cmd in list_commands(held_by) {
            let out = match runner.run(&cmd, LIST_TIMEOUT) {
                Ok(o) => o,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    missing = Some(format!("{}: {e}", cmd[0]));
                    continue;
                }
                Err(e) => {
                    looked = true;
                    list.unread.push(format!("{}: {e}", cmd[0]));
                    continue;
                }
            };
            looked = true;
            if out.code != 0 {
                if !means_absent(&cmd[0], &out) {
                    list.unread.push(why(&cmd[0], &out));
                }
                continue;
            }
            let members: Vec<String> = if held_by == Backend::Nftables {
                match parse_nft(&out.stdout) {
                    Ok(bans) => bans.into_iter().map(|(ip, _)| ip.to_string()).collect(),
                    Err(e) => {
                        list.unread.push(e);
                        continue;
                    }
                }
            } else {
                parse_blocked(&out.stdout, b == Backend::Netsh)
            };
            for a in members {
                if seen.insert(host(&a).to_string()) {
                    list.found.push(a);
                }
            }
        }
    }
    match missing {
        Some(m) if !looked => Err(format!("could not read firewall rules: {m}")),
        _ => Ok(list),
    }
}

/// A failed tool's own words, on one line.
fn why(tool: &str, out: &Output) -> String {
    let text = match out.stderr.trim() {
        "" => out.stdout.trim(),
        text => text,
    };
    let first = text.lines().next().unwrap_or("");
    format!("{tool} (exit {}): {first}", out.code)
}

/// Empty every set at once, for `unblock --all`: one command per address
/// takes minutes for a full set. What this could not remove is still listed
/// afterwards, so its result is not needed.
pub fn empty_sets(runner: &dyn Runner) {
    for set in [NFT_V4, NFT_V6] {
        let cmd = s(&["nft", "flush", "set", "inet", "ipsd", set]);
        let _ = runner.run(&cmd, LIST_TIMEOUT);
    }
    for set in [IPSET_V4, IPSET_V6] {
        let _ = runner.run(&s(&["ipset", "flush", set]), LIST_TIMEOUT);
    }
}

/// Remove one block from every backend that holds it. Ok(true): a rule went
/// away; Ok(false): there was none. An error: one of them may still hold it.
pub fn unblock(b: Backend, ip: &str, runner: &dyn Runner) -> Result<bool, String> {
    let mut removed = false;
    let mut looked = false;
    let mut problems: Vec<String> = Vec::new();
    let mut missing = String::new();
    for cmd in unblock_commands(b, ip) {
        match runner.run(&cmd, LIST_TIMEOUT) {
            Ok(o) => {
                looked = true;
                removed |= o.code == 0;
                if o.code != 0 && !means_absent(&cmd[0], &o) {
                    problems.push(why(&cmd[0], &o));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => missing = format!("{}: {e}", cmd[0]),
            Err(e) => problems.push(format!("{}: {e}", cmd[0])),
        }
    }
    if !looked && problems.is_empty() {
        problems.push(missing);
    }
    if problems.is_empty() {
        return Ok(removed);
    }
    let so_far = if removed {
        "one rule removed, but "
    } else {
        ""
    };
    Err(format!("{ip}: {so_far}{}", problems.join("; ")))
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
            conntrack_command("192.0.2.4", 40000, "192.0.2.1", 80).join(" "),
            "conntrack -G -p tcp -s 192.0.2.4 -d 192.0.2.1 --sport 40000 --dport 80"
        );
    }

    /// Answers by program name; a program not listed is not installed.
    #[cfg(not(windows))]
    struct Fake(Vec<(&'static str, i32, &'static str)>);

    #[cfg(not(windows))]
    impl Runner for Fake {
        fn feed(&self, cmd: &[String], _: &str, _: Duration) -> io::Result<Output> {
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
            list_blocked(Backend::Ipset, &old).unwrap().found,
            ["198.51.100.4/32"]
        );
        assert_eq!(unblock(Backend::Ipset, "198.51.100.4", &old), Ok(true));
        // No ipset installed at all: the same answer.
        let no_ipset = Fake(vec![("iptables", 0, RULE)]);
        assert_eq!(
            list_blocked(Backend::Ipset, &no_ipset).unwrap().found.len(),
            1
        );
        // Nothing ever blocked is an empty list; no firewall tool is an error.
        let clean = Fake(vec![("ipset", 1, NO_SET), ("iptables", 0, "")]);
        assert_eq!(
            list_blocked(Backend::Ipset, &clean).unwrap(),
            Listing::default()
        );
        assert!(list_blocked(Backend::Ipset, &Fake(vec![])).is_err());
        // Nor does a tool that hangs, or one whose answer makes no sense.
        struct Hangs;
        impl Runner for Hangs {
            fn feed(&self, _: &[String], _: &str, _: Duration) -> io::Result<Output> {
                Err(io::ErrorKind::TimedOut.into())
            }
        }
        assert!(!list_blocked(Backend::Ipset, &Hangs)
            .unwrap()
            .unread
            .is_empty());
        let junk = Fake(vec![("nft", 0, "junk")]);
        assert_eq!(
            list_blocked(Backend::Nftables, &junk).unwrap().unread.len(),
            2
        );
        // A network is never handed to `ipset del`.
        assert_eq!(unblock_commands(Backend::Ipset, "198.51.100.0/24").len(), 1);
        assert_eq!(
            unblock_commands(Backend::Nftables, "2001:db8::4")[0].join(" "),
            "nft delete element inet ipsd ban6 { 2001:db8::4 }"
        );
        assert_eq!(
            unblock_commands(Backend::Ipset, "198.51.100.4/32")[0],
            s(&["ipset", "del", IPSET_V4, "198.51.100.4"])
        );
        // "Could not look" is never "nothing there".
        let denied = Fake(vec![
            ("ipset", 1, "Kernel error: Operation not permitted"),
            ("iptables", 0, ""),
        ]);
        assert_eq!(
            list_blocked(Backend::Ipset, &denied).unwrap().unread.len(),
            2
        );
        assert!(unblock(Backend::Ipset, "198.51.100.4", &denied).is_err());
        let denied = Fake(vec![("nft", 1, "Error: Operation not permitted")]);
        assert_eq!(
            list_blocked(Backend::Nftables, &denied)
                .unwrap()
                .unread
                .len(),
            2
        );
        // One backend that cannot be read hides nothing of the others.
        let mixed = Fake(vec![
            ("ipset", 1, "Cannot open session"),
            ("iptables", 0, RULE),
        ]);
        let list = list_blocked(Backend::Nftables, &mixed).unwrap();
        assert_eq!((list.found.len(), list.unread.len()), (1, 2));
    }

    #[test]
    fn nft_lists_are_read() {
        let json = r#"{"nftables": [{"metainfo": {"version": "1.0.9"}}, {"set": {"family": "inet",
            "name": "ban4", "table": "ipsd", "type": "ipv4_addr", "flags": ["timeout"], "elem": [
            "192.0.2.4", {"elem": {"val": "192.0.2.9", "timeout": 3600, "expires": 3599}}]}}]}"#;
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            parse_nft(json).unwrap(),
            [
                (ip("192.0.2.4"), None),
                (ip("192.0.2.9"), Some(Duration::from_secs(3599)))
            ]
        );
        assert!(parse_nft(r#"{"nftables": [{"set": {"elem": ["x"]}}]}"#).is_err());
        assert!(parse_nft("Error").is_err());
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
        assert!(!handshake_in(closed), "a forger can get this far");
        let syn = "tcp      6 100 SYN_SENT src=192.0.2.9 dst=192.0.2.1\ntcp 6 50 SYN_RECV src=x\n";
        assert!(handshake_in(est));
        assert!(handshake_in(tw));
        assert!(!handshake_in(syn));
        assert!(!handshake_in(
            "conntrack v1.4.8 (conntrack-tools): 0 flow entries have been shown.\n"
        ));
    }
}

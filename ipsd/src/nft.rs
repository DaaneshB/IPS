//! The kernel's side of a ban, through the `nft` tool.
//!
//! ipsd owns one table, `inet ipsd`, and changes it in all-or-nothing
//! transactions. It drops at prerouting before connection tracking and
//! Docker's address translation, so a ban also covers published container
//! ports and connections that are already open. The allowlist is in the
//! kernel too, ahead of the bans: a wrong ban cannot lock the operator out.
//!
//! [`Nft`] is the running sensor's hold on that table. [`list`], [`lift`] and
//! [`lift_all`] are for `ipsd list` and `ipsd unblock`: bans outlive the
//! process that made them, so they are read back from the kernel.

use crate::ledger::{Ban, FwError, Table};
use crate::tool::{Runner, TIMEOUT};
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Reading or writing every ban (65,536 by default).
const TIMEOUT_ALL: Duration = Duration::from_secs(10);

/// The sets that hold the bans.
const BAN4: &str = "ban4";
const BAN6: &str = "ban6";

fn nft(
    runner: &dyn Runner,
    args: &[&str],
    script: &str,
    timeout: Duration,
) -> Result<String, FwError> {
    let mut cmd = vec!["nft".to_string()];
    cmd.extend(args.iter().map(|a| a.to_string()));
    match runner.feed(&cmd, script, timeout) {
        Ok(o) if o.code == 0 => Ok(o.stdout),
        Ok(o) if o.stderr.contains("No such file or directory") => Err(FwError::Missing),
        // Its first line; the rest repeats the script.
        Ok(o) => Err(FwError::Failed(format!(
            "nft: {}",
            o.stderr.lines().next().unwrap_or("failed").trim()
        ))),
        Err(e) => Err(FwError::Failed(format!("nft: {e}"))),
    }
}

/// The bans in one set, and how long each has left.
fn read_set(runner: &dyn Runner, set: &str) -> Result<Vec<(IpAddr, Option<Duration>)>, FwError> {
    let args = ["-j", "list", "set", "inet", "ipsd", set];
    parse_set(&nft(runner, &args, "", TIMEOUT_ALL)?).map_err(FwError::Failed)
}

/// The members of one set, from `nft -j list set`, and how long each has left.
fn parse_set(json: &str) -> Result<Vec<(IpAddr, Option<Duration>)>, String> {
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

/// Who is banned. A set that is not there holds nobody.
pub fn list(runner: &dyn Runner) -> Result<Vec<IpAddr>, FwError> {
    let mut found = Vec::new();
    for set in [BAN4, BAN6] {
        match read_set(runner, set) {
            Err(FwError::Missing) => {}
            bans => found.extend(bans?.into_iter().map(|(ip, _)| ip)),
        }
    }
    found.sort();
    Ok(found)
}

/// Lift one ban. False if there was none.
pub fn lift(runner: &dyn Runner, ip: &IpAddr) -> Result<bool, FwError> {
    let element = format!("{{ {ip} }}");
    let args = ["delete", "element", "inet", "ipsd", set_of(ip), &element];
    match nft(runner, &args, "", TIMEOUT) {
        Err(FwError::Missing) => Ok(false),
        done => done.map(|_| true),
    }
}

/// Lift every ban, a whole set at once: one by one takes minutes for a full
/// set.
pub fn lift_all(runner: &dyn Runner) -> Result<(), FwError> {
    for set in [BAN4, BAN6] {
        match nft(
            runner,
            &["flush", "set", "inet", "ipsd", set],
            "",
            TIMEOUT_ALL,
        ) {
            Err(FwError::Missing) => {}
            done => drop(done?),
        }
    }
    Ok(())
}

fn set_of(ip: &IpAddr) -> &'static str {
    if ip.is_ipv4() {
        BAN4
    } else {
        BAN6
    }
}

fn add(script: &mut String, ban: &Ban) {
    let left = ban.until.saturating_duration_since(Instant::now());
    let left = left.as_millis().div_ceil(1000);
    if left > 0 {
        let (set, ip) = (set_of(&ban.ip), ban.ip);
        *script += &format!("add element inet ipsd {set} {{ {ip} timeout {left}s }}\n");
    }
}

/// Deleting an absent element fails the whole transaction, so it is added first.
fn remove(script: &mut String, ip: &IpAddr) {
    let set = set_of(ip);
    *script += &format!("add element inet ipsd {set} {{ {ip} }}\n");
    *script += &format!("delete element inet ipsd {set} {{ {ip} }}\n");
}

/// nft 1.1 prints how many elements a set holds, `size 100 # count 1`, even
/// with `-t`. Every ban would look like a change to the table.
fn without_counts(rules: &str) -> String {
    let line = |l: &str| match l.split_once("# count ") {
        Some((size, _)) if l.trim_start().starts_with("size ") => size.trim_end().to_string(),
        _ => l.to_string(),
    };
    rules.lines().map(line).collect::<Vec<_>>().join("\n")
}

pub struct Nft {
    allow: Vec<IpNet>,
    max: usize,
    runner: Arc<dyn Runner>,
    /// The table as the kernel printed it after the last install.
    rules: Option<String>,
}

impl Nft {
    pub fn new(allow: &[IpNet], max: usize, runner: Arc<dyn Runner>) -> Self {
        Nft {
            allow: allow.iter().map(IpNet::trunc).collect(),
            max,
            runner,
            rules: None,
        }
    }

    /// Everything in the table but the bans: `-t` leaves out what is in the
    /// sets, so the allowlist is read by itself.
    fn list_rules(&self) -> Result<String, FwError> {
        let mut rules = nft(
            &*self.runner,
            &["-s", "-t", "list", "table", "inet", "ipsd"],
            "",
            TIMEOUT,
        )?;
        for set in ["allow4", "allow6"] {
            rules += &nft(
                &*self.runner,
                &["-s", "list", "set", "inet", "ipsd", set],
                "",
                TIMEOUT,
            )?;
        }
        Ok(without_counts(&rules))
    }

    fn script(&self) -> String {
        let allow = |v4: bool| {
            let nets: Vec<String> = self
                .allow
                .iter()
                .filter(|n| n.addr().is_ipv4() == v4)
                .map(IpNet::to_string)
                .collect();
            if nets.is_empty() {
                String::new()
            } else {
                format!("elements = {{ {} }}", nets.join(", "))
            }
        };
        // Room for bans that have ended and are not cleared away yet.
        let size = self.max + self.max / 4 + 256;
        format!(
            "add table inet ipsd\n\
             delete table inet ipsd\n\
             table inet ipsd {{\n\
             set allow4 {{\n type ipv4_addr\n flags interval\n auto-merge\n {}\n }}\n\
             set allow6 {{\n type ipv6_addr\n flags interval\n auto-merge\n {}\n }}\n\
             set {BAN4} {{\n type ipv4_addr\n flags timeout\n size {size}\n }}\n\
             set {BAN6} {{\n type ipv6_addr\n flags timeout\n size {size}\n }}\n\
             chain pre {{\n type filter hook prerouting priority -310; policy accept;\n\
             ip saddr @allow4 accept\n\
             ip6 saddr @allow6 accept\n\
             ip saddr @{BAN4} counter drop\n\
             ip6 saddr @{BAN6} counter drop\n }}\n\
             # Changes nothing. The kernel tracks connections only while some\n\
             # rule asks about them, and ipsd needs that to prove a source.\n\
             chain track {{\n type filter hook input priority 300; policy accept;\n\
             ct state established accept\n }}\n\
             }}\n",
            allow(true),
            allow(false)
        )
    }
}

impl Table for Nft {
    fn install(&mut self, bans: &[Ban]) -> Result<(), FwError> {
        let mut script = self.script();
        bans.iter().for_each(|b| add(&mut script, b));
        self.rules = None;
        nft(&*self.runner, &["-f", "-"], &script, TIMEOUT_ALL)?;
        self.rules = Some(self.list_rules()?);
        Ok(())
    }

    fn apply(&mut self, new: &[Ban], del: &[IpAddr]) -> Result<(), FwError> {
        let mut script = String::new();
        del.iter().for_each(|ip| remove(&mut script, ip));
        for ban in new {
            // Removed first: adding a ban that exists keeps its old timeout.
            remove(&mut script, &ban.ip);
            add(&mut script, ban);
        }
        nft(&*self.runner, &["-f", "-"], &script, TIMEOUT).map(|_| ())
    }

    fn intact(&mut self) -> Result<bool, FwError> {
        match self.list_rules() {
            Ok(now) => Ok(self.rules.as_ref() == Some(&now)),
            Err(FwError::Missing) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn banned(&mut self) -> Result<HashMap<IpAddr, Option<Duration>>, FwError> {
        let mut found = HashMap::new();
        for set in [BAN4, BAN6] {
            found.extend(read_set(&*self.runner, set)?);
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocker::tests::Fake;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_number_of_bans_is_not_part_of_the_rules() {
        // As printed by nft 1.0.9, and by 1.1.6 with one ban.
        let old = "\tset ban4 {\n\t\tsize 100\n\t\tflags timeout\n\t}";
        let new = "\tset ban4 {\n\t\tsize 100\t# count 1\n\t\tflags timeout\n\t}";
        assert_eq!(without_counts(new), without_counts(old));
        assert_ne!(without_counts(&new.replace("100", "99")), old);
        // Only there: the same words in a rule's comment are still compared.
        let rule = "\t\taccept comment \"# count 1\"";
        assert_eq!(without_counts(rule), rule);
    }

    /// The kernel tests cannot see these: no IPv6 there, and no Docker.
    #[test]
    fn the_table_holds_both_allowlists_and_drops_before_everything_else() {
        let allow = ["192.0.2.0/24", "2001:db8::/64"].map(|n| n.parse().unwrap());
        let t = Nft::new(&allow, 100, Arc::new(crate::tool::SystemRunner)).script();
        assert!(t.contains("elements = { 192.0.2.0/24 }"));
        assert!(t.contains("elements = { 2001:db8::/64 }"));
        // -300 is connection tracking, -100 Docker's address translation.
        assert!(t.contains("hook prerouting priority -310;"));
        let at = |rule: &str| t.find(rule).unwrap();
        assert!(at("ip saddr @allow4 accept") < at("ip saddr @ban4 counter drop"));
        assert!(at("ip6 saddr @allow6 accept") < at("ip6 saddr @ban6 counter drop"));
    }

    #[test]
    fn a_ban_lasts_as_long_as_it_was_told_to() {
        let script = |ms| {
            let mut s = String::new();
            let until = Instant::now() + Duration::from_millis(ms);
            add(
                &mut s,
                &Ban {
                    ip: ip("198.51.100.1"),
                    until,
                },
            );
            s
        };
        assert!(script(59_900).contains("198.51.100.1 timeout 60s"));
        assert!(script(500).contains("timeout 1s"), "rounded up, never away");
    }

    #[test]
    fn lists_are_read() {
        let json = r#"{"nftables": [{"metainfo": {"version": "1.0.9"}}, {"set": {"family": "inet",
            "name": "ban4", "table": "ipsd", "type": "ipv4_addr", "flags": ["timeout"], "elem": [
            "192.0.2.4", {"elem": {"val": "192.0.2.9", "timeout": 3600, "expires": 3599}}]}}]}"#;
        let left = Some(Duration::from_secs(3599));
        let both = [(ip("192.0.2.4"), None), (ip("192.0.2.9"), left)];
        assert_eq!(parse_set(json).unwrap(), both);
        assert!(parse_set(r#"{"nftables": [{"set": {"elem": ["x"]}}]}"#).is_err());
        assert!(parse_set("Error").is_err());
        let there = Fake::new(&[
            ("nft -j list set inet ipsd ban4", 0, json),
            ("nft -j", 0, r#"{"nftables": []}"#),
        ]);
        assert_eq!(list(&there).unwrap(), [ip("192.0.2.4"), ip("192.0.2.9")]);
    }

    #[test]
    fn not_being_able_to_look_is_never_nothing_there() {
        let gone = "Error: No such file or directory";
        let gone = Fake::new(&[("nft", 1, gone)]);
        assert_eq!(list(&gone), Ok(vec![]));
        assert_eq!(lift(&gone, &ip("192.0.2.9")), Ok(false));
        let denied = Fake::new(&[("nft", 1, "Error: Operation not permitted")]);
        let not_installed = Fake::new(&[]);
        for broken in [denied, not_installed] {
            assert!(list(&broken).is_err());
            assert!(lift(&broken, &ip("192.0.2.9")).is_err());
            assert!(lift_all(&broken).is_err());
        }
    }

    #[test]
    fn a_missing_set_does_not_hide_the_other() {
        let bans = r#"{"nftables": [{"set": {"elem": ["2001:db8::4"]}}]}"#;
        let only6 = Fake::new(&[
            ("nft -j list set inet ipsd ban6", 0, bans),
            ("nft flush set inet ipsd ban6", 0, ""),
            ("nft", 1, "Error: No such file or directory"),
        ]);
        assert_eq!(list(&only6), Ok(vec![ip("2001:db8::4")]));
        assert_eq!(lift_all(&only6), Ok(()));
        let last = only6.calls().pop().unwrap();
        assert_eq!(last, "nft flush set inet ipsd ban6");
    }

    #[test]
    fn a_missing_ipv6_set_is_no_error() {
        let bans = r#"{"nftables": [{"set": {"elem": ["192.0.2.4"]}}]}"#;
        let only4 = Fake::new(&[
            ("nft -j list set inet ipsd ban4", 0, bans),
            ("nft flush set inet ipsd ban4", 0, ""),
            ("nft", 1, "Error: No such file or directory"),
        ]);
        assert_eq!(list(&only4), Ok(vec![ip("192.0.2.4")]));
        assert_eq!(lift_all(&only4), Ok(()));
    }

    #[test]
    fn one_ban_is_lifted_from_the_set_that_holds_it() {
        let works = Fake::new(&[("nft", 0, "")]);
        assert_eq!(lift(&works, &ip("2001:db8::4")), Ok(true));
        assert_eq!(
            works.calls(),
            ["nft delete element inet ipsd ban6 { 2001:db8::4 }"]
        );
    }
}

//! The nftables backend (Linux, `IPS_FIREWALL=nftables`, ipsd only).
//!
//! ipsd owns one table, `inet ipsd`, and changes it in all-or-nothing
//! transactions. It drops at prerouting before connection tracking and
//! Docker's address translation, so a ban also covers published container
//! ports and connections that are already open. The allowlist is in the
//! kernel too, ahead of the bans: a wrong ban cannot lock the operator out.
//!
//! [`Ledger`] is what should be banned; the table is what is. Before every
//! batch and every few seconds the two are compared. A table that is gone or
//! changed is put back with every live ban. A single ban missing from an
//! intact table was removed on purpose (`ipsd unblock`), and is forgotten.

use crate::firewall::{self, Runner, NFT_V4, NFT_V6};
use ipnet::IpNet;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Reading the rules, or changing up to one batch of bans.
const NFT_TIMEOUT: Duration = Duration::from_secs(2);
/// Reading or writing every ban (65,536 by default).
const NFT_TIMEOUT_ALL: Duration = Duration::from_secs(10);
/// A ban this close to its end may be gone from the kernel already.
const GRACE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ban {
    pub ip: IpAddr,
    pub until: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FwError {
    /// The table, or something in it, is not there.
    Missing,
    Failed(String),
}

impl std::fmt::Display for FwError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FwError::Missing => f.write_str("ipsd's nftables table is missing"),
            FwError::Failed(why) => f.write_str(why),
        }
    }
}

/// The kernel's side. Replaced in tests.
pub trait Table: Send {
    /// Replace everything ipsd owns, in one transaction.
    fn install(&mut self, bans: &[Ban]) -> Result<(), FwError>;
    /// Remove `del` and add `add`, in one transaction.
    fn apply(&mut self, add: &[Ban], del: &[IpAddr]) -> Result<(), FwError>;
    /// Rules, sets and allowlist are the ones `install` wrote. Not the bans:
    /// this runs before every batch.
    fn intact(&mut self) -> Result<bool, FwError>;
    /// Every ban, and how long it has left.
    fn banned(&mut self) -> Result<HashMap<IpAddr, Option<Duration>>, FwError>;
}

pub struct Nft {
    allow: Vec<IpNet>,
    max: usize,
    runner: Arc<dyn Runner>,
    /// The table as the kernel printed it after the last install.
    rules: Option<String>,
}

fn set_of(ip: &IpAddr) -> &'static str {
    if ip.is_ipv4() {
        NFT_V4
    } else {
        NFT_V6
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

impl Nft {
    pub fn new(allow: &[IpNet], max: usize, runner: Arc<dyn Runner>) -> Self {
        Nft {
            allow: allow.iter().map(IpNet::trunc).collect(),
            max,
            runner,
            rules: None,
        }
    }

    fn nft(&self, args: &[&str], script: &str, timeout: Duration) -> Result<String, FwError> {
        let mut cmd = vec!["nft".to_string()];
        cmd.extend(args.iter().map(|a| a.to_string()));
        match self.runner.feed(&cmd, script, timeout) {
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

    /// Everything in the table but the bans: `-t` leaves out what is in the
    /// sets, so the allowlist is read by itself.
    fn list_rules(&self) -> Result<String, FwError> {
        let mut rules = self.nft(
            &["-s", "-t", "list", "table", "inet", "ipsd"],
            "",
            NFT_TIMEOUT,
        )?;
        for set in ["allow4", "allow6"] {
            rules += &self.nft(&["-s", "list", "set", "inet", "ipsd", set], "", NFT_TIMEOUT)?;
        }
        Ok(without_counts(&rules))
    }

    fn table(&self) -> String {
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
             set {NFT_V4} {{\n type ipv4_addr\n flags timeout\n size {size}\n }}\n\
             set {NFT_V6} {{\n type ipv6_addr\n flags timeout\n size {size}\n }}\n\
             chain pre {{\n type filter hook prerouting priority -310; policy accept;\n\
             ip saddr @allow4 accept\n\
             ip6 saddr @allow6 accept\n\
             ip saddr @{NFT_V4} counter drop\n\
             ip6 saddr @{NFT_V6} counter drop\n }}\n\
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
        let mut script = self.table();
        bans.iter().for_each(|b| add(&mut script, b));
        self.rules = None;
        self.nft(&["-f", "-"], &script, NFT_TIMEOUT_ALL)?;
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
        self.nft(&["-f", "-"], &script, NFT_TIMEOUT).map(|_| ())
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
        for set in [NFT_V4, NFT_V6] {
            let list = ["-j", "list", "set", "inet", "ipsd", set];
            let json = self.nft(&list, "", NFT_TIMEOUT_ALL)?;
            found.extend(firewall::parse_nft(&json).map_err(FwError::Failed)?);
        }
        Ok(found)
    }
}

/// What the firewall did with one request. Nothing else may claim that an
/// address is blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockResult {
    Blocked,
    Already,
    /// Not blocked on purpose.
    Refused(&'static str),
    Failed(String),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reconciled {
    /// The table was missing or changed, and was put back with this many bans.
    pub repaired: Option<usize>,
    /// Bans somebody removed.
    pub released: Vec<IpAddr>,
}

pub struct Ledger<T: Table> {
    table: T,
    want: HashMap<IpAddr, Instant>,
    max: usize,
    timeout: Duration,
}

impl<T: Table> Ledger<T> {
    /// Take over the bans an earlier run left in the kernel, less those that
    /// `allowed` now covers, and write the table. An error means blocking
    /// would not work, so the caller refuses to start.
    pub fn open(
        mut table: T,
        max: usize,
        timeout: Duration,
        allowed: impl Fn(&IpAddr) -> bool,
    ) -> Result<Self, FwError> {
        let old = match table.banned() {
            Err(FwError::Missing) => HashMap::new(),
            other => other?,
        };
        let now = Instant::now();
        let mut old: Vec<(IpAddr, Instant)> = old
            .into_iter()
            .filter(|(ip, _)| !allowed(ip))
            .map(|(ip, left)| (ip, now + left.unwrap_or(timeout).min(timeout)))
            .collect();
        old.sort_by_key(|&(_, until)| std::cmp::Reverse(until));
        old.truncate(max);
        let mut ledger = Ledger {
            table,
            want: old.into_iter().collect(),
            max,
            timeout,
        };
        ledger.install()?;
        Ok(ledger)
    }

    /// Every ban and its end.
    pub fn bans(&self) -> Vec<Ban> {
        let ban = |(ip, until): (&IpAddr, &Instant)| Ban {
            ip: *ip,
            until: *until,
        };
        self.want.iter().map(ban).collect()
    }

    fn install(&mut self) -> Result<(), FwError> {
        let bans = self.bans();
        self.table.install(&bans)
    }

    fn expire(&mut self) {
        let now = Instant::now();
        self.want.retain(|_, until| *until > now);
    }

    fn repair(&mut self) -> Result<Option<usize>, FwError> {
        if self.table.intact()? {
            return Ok(None);
        }
        self.install()?;
        Ok(Some(self.want.len()))
    }

    /// Ban every address in one transaction. Returns what became of each, in
    /// order, the bans dropped early to make room, and any repair.
    #[allow(clippy::type_complexity)]
    pub fn block(&mut self, ips: &[IpAddr]) -> (Vec<BlockResult>, Vec<IpAddr>, Option<usize>) {
        self.expire();
        let failed = |e: FwError| vec![BlockResult::Failed(e.to_string()); ips.len()];
        let mut repaired = match self.repair() {
            Ok(r) => r,
            Err(e) => return (failed(e), vec![], None),
        };
        let until = Instant::now() + self.timeout;
        let mut seen = HashSet::new();
        let new: Vec<Ban> = ips
            .iter()
            .filter(|ip| !self.want.contains_key(ip) && seen.insert(**ip))
            .take(self.max)
            .map(|ip| Ban { ip: *ip, until })
            .collect();
        if !new.is_empty() {
            let over = (self.want.len() + new.len()).saturating_sub(self.max);
            let mut first = self.bans();
            first.sort_by_key(|b| b.until);
            let evicted: Vec<IpAddr> = first.iter().take(over).map(|b| b.ip).collect();
            let mut applied = self.table.apply(&new, &evicted);
            if applied == Err(FwError::Missing) {
                // It went away since the check above.
                applied = self.install().and_then(|()| {
                    repaired = Some(self.want.len());
                    self.table.apply(&new, &evicted)
                });
            }
            if let Err(e) = applied {
                let already = |ip: &IpAddr| self.want.contains_key(ip);
                let results = ips.iter().map(|ip| match already(ip) {
                    true => BlockResult::Already,
                    false => BlockResult::Failed(e.to_string()),
                });
                return (results.collect(), vec![], repaired);
            }
            evicted.iter().for_each(|ip| {
                self.want.remove(ip);
            });
            self.want.extend(new.iter().map(|b| (b.ip, b.until)));
            let mut fresh: HashSet<IpAddr> = new.iter().map(|b| b.ip).collect();
            let results = ips.iter().map(|ip| {
                if fresh.remove(ip) {
                    BlockResult::Blocked
                } else if self.want.contains_key(ip) {
                    BlockResult::Already
                } else {
                    BlockResult::Failed("more addresses at once than IPS_BLOCK_MAX".into())
                }
            });
            return (results.collect(), evicted, repaired);
        }
        (vec![BlockResult::Already; ips.len()], vec![], repaired)
    }

    pub fn reconcile(&mut self) -> Result<Reconciled, FwError> {
        self.expire();
        let repaired = self.repair()?;
        if repaired.is_some() {
            return Ok(Reconciled {
                repaired,
                released: vec![],
            });
        }
        let kernel = match self.table.banned() {
            Err(FwError::Missing) => return Ok(Reconciled::default()), // the next check repairs it
            other => other?,
        };
        let soon = Instant::now() + GRACE;
        let gone = |(ip, until): (&IpAddr, &Instant)| {
            (*until > soon && !kernel.contains_key(ip)).then_some(*ip)
        };
        let released: Vec<IpAddr> = self.want.iter().filter_map(gone).collect();
        released.iter().for_each(|ip| {
            self.want.remove(ip);
        });
        Ok(Reconciled {
            repaired: None,
            released,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Kernel {
        bans: HashMap<IpAddr, Instant>,
        there: bool,
        broken: bool,
        /// Goes away right after the next look at it.
        vanishes: bool,
    }

    /// A table in memory, with a handle for the test to damage it.
    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<Kernel>>);

    impl Fake {
        fn up(&self) -> Result<std::sync::MutexGuard<'_, Kernel>, FwError> {
            let k = self.0.lock().unwrap();
            if k.broken {
                Err(FwError::Failed("no".into()))
            } else {
                Ok(k)
            }
        }
    }

    impl Table for Fake {
        fn install(&mut self, bans: &[Ban]) -> Result<(), FwError> {
            let mut k = self.up()?;
            k.there = true;
            k.bans = bans.iter().map(|b| (b.ip, b.until)).collect();
            Ok(())
        }
        fn apply(&mut self, add: &[Ban], del: &[IpAddr]) -> Result<(), FwError> {
            let mut k = self.up()?;
            if !k.there {
                return Err(FwError::Missing);
            }
            del.iter().for_each(|ip| {
                k.bans.remove(ip);
            });
            k.bans.extend(add.iter().map(|b| (b.ip, b.until)));
            Ok(())
        }
        fn intact(&mut self) -> Result<bool, FwError> {
            let mut k = self.up()?;
            let there = k.there;
            if std::mem::take(&mut k.vanishes) {
                *k = Kernel::default();
            }
            Ok(there)
        }
        fn banned(&mut self) -> Result<HashMap<IpAddr, Option<Duration>>, FwError> {
            let k = self.up()?;
            if !k.there {
                return Err(FwError::Missing);
            }
            let left = |t: &Instant| Some(t.saturating_duration_since(Instant::now()));
            Ok(k.bans.iter().map(|(ip, t)| (*ip, left(t))).collect())
        }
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

    fn ip(n: u8) -> IpAddr {
        [198, 51, 100, n].into()
    }
    const HOUR: Duration = Duration::from_secs(3600);
    fn ledger(max: usize) -> (Ledger<Fake>, Fake) {
        let fake = Fake::default();
        (
            Ledger::open(fake.clone(), max, HOUR, |_| false).unwrap(),
            fake,
        )
    }

    #[test]
    fn only_what_the_kernel_took_is_blocked() {
        let (mut l, k) = ledger(10);
        let (r, _, _) = l.block(&[ip(1), ip(2), ip(1)]);
        use BlockResult::*;
        assert_eq!(r, [Blocked, Blocked, Already]);
        k.0.lock().unwrap().broken = true;
        let (r, _, _) = l.block(&[ip(3)]);
        assert_eq!(r, [Failed("no".into())]);
        k.0.lock().unwrap().broken = false;
        assert_eq!(l.block(&[ip(3)]).0, [Blocked], "a failure is not a ban");
        assert_eq!(k.0.lock().unwrap().bans.len(), 3);
    }

    /// The kernel tests cannot see these: no IPv6 there, and no Docker.
    #[test]
    fn the_table_holds_both_allowlists_and_drops_before_everything_else() {
        let allow = ["192.0.2.0/24", "2001:db8::/64"].map(|n| n.parse().unwrap());
        let t = Nft::new(&allow, 100, Arc::new(crate::firewall::SystemRunner)).table();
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
            add(&mut s, &Ban { ip: ip(1), until });
            s
        };
        assert!(script(59_900).contains("198.51.100.1 timeout 60s"));
        assert!(script(500).contains("timeout 1s"), "rounded up, never away");
    }

    #[test]
    fn a_lost_table_comes_back_with_its_bans() {
        let (mut l, k) = ledger(10);
        l.block(&[ip(1), ip(2)]);
        *k.0.lock().unwrap() = Kernel::default();
        assert_eq!(l.reconcile().unwrap().repaired, Some(2));
        assert_eq!(k.0.lock().unwrap().bans.len(), 2);
        // Also right before the next block, not only on the timer.
        *k.0.lock().unwrap() = Kernel::default();
        assert_eq!(l.block(&[ip(3)]).2, Some(2));
        assert_eq!(k.0.lock().unwrap().bans.len(), 3);
        assert_eq!(l.reconcile().unwrap(), Reconciled::default());
        // Or between that check and the block.
        k.0.lock().unwrap().vanishes = true;
        let (r, _, repaired) = l.block(&[ip(4)]);
        assert_eq!((r, repaired), (vec![BlockResult::Blocked], Some(3)));
        assert_eq!(k.0.lock().unwrap().bans.len(), 4);
    }

    #[test]
    fn one_ban_removed_by_hand_is_forgotten_and_can_come_back() {
        let (mut l, k) = ledger(10);
        l.block(&[ip(1), ip(2)]);
        k.0.lock().unwrap().bans.remove(&ip(1));
        assert_eq!(l.reconcile().unwrap().released, [ip(1)]);
        assert_eq!(l.block(&[ip(1)]).0, [BlockResult::Blocked]);
    }

    #[test]
    fn at_the_limit_the_ban_closest_to_its_end_goes() {
        let (mut l, k) = ledger(2);
        l.block(&[ip(1)]);
        std::thread::sleep(Duration::from_millis(5));
        l.block(&[ip(2)]);
        let (r, evicted, _) = l.block(&[ip(3)]);
        assert_eq!((r, evicted), (vec![BlockResult::Blocked], vec![ip(1)]));
        assert!(!k.0.lock().unwrap().bans.contains_key(&ip(1)));
        let (r, _, _) = l.block(&[ip(4), ip(5), ip(6)]);
        assert!(matches!(r[2], BlockResult::Failed(_)), "{r:?}");
        assert_eq!(k.0.lock().unwrap().bans.len(), 2);
    }

    #[test]
    fn a_restart_takes_over_what_is_left() {
        let (mut l, k) = ledger(10);
        l.block(&[ip(1), ip(2), ip(3)]);
        let short = Duration::from_secs(60);
        let l = Ledger::open(k.clone(), 10, short, |a| *a == ip(2)).unwrap();
        let bans = l.bans();
        assert_eq!(bans.len(), 2, "the new allowlist applies");
        assert!(bans
            .iter()
            .all(|b| b.ip != ip(2) && b.until.saturating_duration_since(Instant::now()) <= short));
        let l = Ledger::open(k.clone(), 1, short, |_| false).unwrap();
        assert_eq!(l.bans().len(), 1, "and the new limit");
        k.0.lock().unwrap().broken = true;
        assert!(Ledger::open(k, 2, short, |_| false).is_err());
    }
}

//! What should be banned. The kernel's table is what is ([`Table`], `nft.rs`).
//!
//! Before every batch the table's rules are checked, and every 10 seconds its
//! bans too. A table that is gone or changed is put back with every live ban.
//! A single ban missing from an intact table was removed on purpose
//! (`ipsd unblock`), and is forgotten.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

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

/// What became of one address. Nothing else may claim that it is blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockResult {
    Blocked,
    Already,
    Failed(String),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Batch {
    /// For each address, in order.
    pub results: Vec<BlockResult>,
    /// Bans dropped early to make room.
    pub evicted: Vec<IpAddr>,
    /// The table was missing or changed, and was put back with this many bans.
    pub repaired: Option<usize>,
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

    /// Ban every address, in one transaction.
    pub fn block(&mut self, ips: &[IpAddr]) -> Batch {
        self.expire();
        let mut batch = Batch {
            results: vec![BlockResult::Already; ips.len()],
            evicted: vec![],
            repaired: None,
        };
        match self.repair() {
            Ok(repaired) => batch.repaired = repaired,
            Err(e) => {
                batch.results.fill(BlockResult::Failed(e.to_string()));
                return batch;
            }
        }
        let until = Instant::now() + self.timeout;
        let mut seen = HashSet::new();
        let new: Vec<Ban> = ips
            .iter()
            .filter(|ip| !self.want.contains_key(ip) && seen.insert(**ip))
            .take(self.max)
            .map(|ip| Ban { ip: *ip, until })
            .collect();
        if new.is_empty() {
            return batch;
        }
        let over = (self.want.len() + new.len()).saturating_sub(self.max);
        let mut first = self.bans();
        first.sort_by_key(|b| b.until);
        let evicted: Vec<IpAddr> = first.iter().take(over).map(|b| b.ip).collect();
        let mut applied = self.table.apply(&new, &evicted);
        if applied == Err(FwError::Missing) {
            // It went away since the check above.
            applied = self.install().and_then(|()| {
                batch.repaired = Some(self.want.len());
                self.table.apply(&new, &evicted)
            });
        }
        if let Err(e) = applied {
            for (ip, result) in ips.iter().zip(&mut batch.results) {
                if !self.want.contains_key(ip) {
                    *result = BlockResult::Failed(e.to_string());
                }
            }
            return batch;
        }
        evicted.iter().for_each(|ip| {
            self.want.remove(ip);
        });
        self.want.extend(new.iter().map(|b| (b.ip, b.until)));
        let mut fresh: HashSet<IpAddr> = new.iter().map(|b| b.ip).collect();
        for (ip, result) in ips.iter().zip(&mut batch.results) {
            if fresh.remove(ip) {
                *result = BlockResult::Blocked;
            } else if !self.want.contains_key(ip) {
                *result = BlockResult::Failed("more addresses at once than IPS_BLOCK_MAX".into());
            }
        }
        batch.evicted = evicted;
        batch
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
    use std::sync::{Arc, Mutex};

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
        let r = l.block(&[ip(1), ip(2), ip(1)]).results;
        use BlockResult::*;
        assert_eq!(r, [Blocked, Blocked, Already]);
        k.0.lock().unwrap().broken = true;
        let r = l.block(&[ip(3)]).results;
        assert_eq!(r, [Failed("no".into())]);
        k.0.lock().unwrap().broken = false;
        assert_eq!(
            l.block(&[ip(3)]).results,
            [Blocked],
            "a failure is not a ban"
        );
        assert_eq!(k.0.lock().unwrap().bans.len(), 3);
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
        assert_eq!(l.block(&[ip(3)]).repaired, Some(2));
        assert_eq!(k.0.lock().unwrap().bans.len(), 3);
        assert_eq!(l.reconcile().unwrap(), Reconciled::default());
        // Or between that check and the block.
        k.0.lock().unwrap().vanishes = true;
        let b = l.block(&[ip(4)]);
        assert_eq!(
            (b.results, b.repaired),
            (vec![BlockResult::Blocked], Some(3))
        );
        assert_eq!(k.0.lock().unwrap().bans.len(), 4);
    }

    #[test]
    fn one_ban_removed_by_hand_is_forgotten_and_can_come_back() {
        let (mut l, k) = ledger(10);
        l.block(&[ip(1), ip(2)]);
        k.0.lock().unwrap().bans.remove(&ip(1));
        assert_eq!(l.reconcile().unwrap().released, [ip(1)]);
        assert_eq!(l.block(&[ip(1)]).results, [BlockResult::Blocked]);
    }

    #[test]
    fn at_the_limit_the_ban_closest_to_its_end_goes() {
        let (mut l, k) = ledger(2);
        l.block(&[ip(1)]);
        std::thread::sleep(Duration::from_millis(5));
        l.block(&[ip(2)]);
        let b = l.block(&[ip(3)]);
        assert_eq!(
            (b.results, b.evicted),
            (vec![BlockResult::Blocked], vec![ip(1)])
        );
        assert!(!k.0.lock().unwrap().bans.contains_key(&ip(1)));
        let r = l.block(&[ip(4), ip(5), ip(6)]).results;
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

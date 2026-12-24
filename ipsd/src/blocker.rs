//! The response side: block requests go on a queue to one thread, so a slow
//! firewall never stalls inspection. For every request that thread
//!
//! * makes sure that the source is real: ipsd saw it complete the handshake
//!   (`flows.rs`), or conntrack knows the very connection that matched
//!   (Linux). An ACK flag alone is evidence, not proof;
//! * hands it to the firewall: nftables takes a whole batch in one
//!   transaction (`nft.rs`), the older backends one address at a time;
//! * logs what the firewall answered. `BLOCK` means the kernel took it.
//!
//! A source that should be blocked and is not stays *owed*: its next hit
//! asks again, instead of having to reach the threshold once more.

use crate::firewall::{self, Backend, Runner};
use crate::logger::{Fields, Logger};
use crate::nft::{BlockResult, Ledger, Nft};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// A hung tool is killed after this.
const TOOL_TIMEOUT: Duration = Duration::from_secs(2);

/// Bounded, like `post_detection._block_queue`: a spray of spoofed sources
/// used to grow the queue without limit, each request a conntrack run with
/// real blocks waiting behind it. Overflow is dropped and counted.
pub const QUEUE_MAX: usize = 1024;
const BATCH: usize = 256;
/// How often the kernel's table is compared with the ledger.
const RECONCILE: Duration = Duration::from_secs(10);

/// How long a connection that conntrack did not know is not asked about
/// again. Per connection: per address, one forged packet every 30 seconds
/// kept its sender from being blocked.
const REFUSED_TTL: Duration = Duration::from_secs(30);
/// How long a source stays owed, as long as the threshold's window.
const OWED_TTL: Duration = Duration::from_secs(60);
/// The pause after a failure, so a broken firewall is not asked per packet.
const RETRY_AFTER: Duration = Duration::from_secs(2);
const MAX_REMEMBERED: usize = 4096;

/// Lines of one kind per minute; the rest are counted. Every request comes
/// from the network, and each may be refused or fail.
const LINES_PER_MINUTE: u64 = 10;
const MINUTE: Duration = Duration::from_secs(60);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Clone)]
pub struct Request {
    pub ip: String,
    pub attack: String,
    pub port: u16,
    /// Seconds detection took.
    pub response_time: f64,
    /// With the two ports: the connection conntrack must know.
    pub dst: String,
    pub src_port: u16,
    /// The source answered this host's SYN-ACK (`flows::Handshakes`).
    pub proven: bool,
    pub asked: Instant,
}

impl Request {
    fn flow(&self) -> (String, u16, u16) {
        (self.ip.clone(), self.src_port, self.port)
    }
}

/// What conntrack says about one connection.
#[derive(Debug, PartialEq, Eq)]
enum Proof {
    Confirmed,
    NoSuchFlow,
    /// It could not be asked. Never taken for proof.
    Unknown(String),
}

/// At most [`LINES_PER_MINUTE`] lines, then a count.
#[derive(Default)]
struct Quiet {
    since: Option<Instant>,
    lines: u64,
    hidden: u64,
}

impl Quiet {
    fn allow(&mut self, now: Instant) -> bool {
        self.since.get_or_insert(now);
        self.lines += 1;
        if self.lines > LINES_PER_MINUTE {
            self.hidden += 1;
        }
        self.lines <= LINES_PER_MINUTE
    }

    /// What was held back, once the minute is over or `all` is wanted.
    fn due(&mut self, now: Instant, all: bool) -> Option<u64> {
        if !all && self.since.map_or(true, |t| now - t < MINUTE) {
            return None;
        }
        let hidden = std::mem::take(self).hidden;
        (hidden > 0).then_some(hidden)
    }
}

pub struct Core {
    pub backend: Backend,
    pub conntrack_check: String,
    pub block_timeout: i64,
    pub block_max: i64,
    runner: Arc<dyn Runner>,
    logger: Arc<Logger>,
    /// Set by `prepare` for the nftables backend.
    ledger: Mutex<Option<Ledger<Nft>>>,
    /// Address -> when the block ends (iptables and netsh rules never do).
    blocked: Mutex<HashMap<String, Option<Instant>>>,
    ipset_ready: Mutex<HashSet<&'static str>>,
    refused_flows: Mutex<HashMap<(String, u16, u16), Instant>>,
    /// Address -> when it may be asked for again.
    owed: Mutex<HashMap<String, Instant>>,
    quiet_refused: Mutex<Quiet>,
    quiet_failed: Mutex<Quiet>,
    /// Requests refused for want of a completed connection.
    pub refused: AtomicU64,
    /// Requests that should have become a block and did not.
    pub failed: AtomicU64,
    /// Times the table could not be compared with the ledger.
    pub unchecked: AtomicU64,
    check_failed: AtomicBool,
}

impl Core {
    pub fn new(
        backend: Backend,
        conntrack_check: &str,
        block_timeout: i64,
        block_max: i64,
        runner: Arc<dyn Runner>,
        logger: Arc<Logger>,
    ) -> Self {
        Core {
            backend,
            conntrack_check: conntrack_check.to_string(),
            block_timeout,
            block_max,
            runner,
            logger,
            ledger: Mutex::new(None),
            blocked: Mutex::new(HashMap::new()),
            ipset_ready: Mutex::new(HashSet::new()),
            refused_flows: Mutex::new(HashMap::new()),
            owed: Mutex::new(HashMap::new()),
            quiet_refused: Mutex::default(),
            quiet_failed: Mutex::default(),
            refused: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            unchecked: AtomicU64::new(0),
            check_failed: AtomicBool::new(false),
        }
    }

    fn asks_conntrack(&self) -> bool {
        self.backend != Backend::Netsh && self.conntrack_check != "off"
    }

    /// Make sure blocking can work, before anything claims that it does:
    /// conntrack answers, the backend's own tools work, and the nftables
    /// table is in place with the bans that an earlier run left. Addresses
    /// that are allowlisted by now are let out of every backend.
    pub fn prepare(&self, allowed: &[ipnet::IpNet]) -> Result<(), String> {
        if self.asks_conntrack() {
            let count = ["conntrack".to_string(), "-C".to_string()];
            let why = match self.runner.run(&count, TOOL_TIMEOUT) {
                Ok(o) if o.code == 0 => None,
                Ok(o) => Some(o.stderr.trim().to_string()),
                Err(e) => Some(e.to_string()),
            };
            if let Some(why) = why {
                return Err(format!(
                    "conntrack cannot be asked whether a source is real: {why}\n  \
                     Install the conntrack package. IPS_CONNTRACK_CHECK=off blocks without asking,\n  \
                     and then anyone who can forge packets chooses who gets blocked."
                ));
            }
        }
        match self.backend {
            Backend::Nftables => self.open_ledger(allowed)?,
            Backend::Ipset if !self.ensure_ipset("0.0.0.0") => {
                return Err(
                    "the ipset cannot be set up. Install the ipset and iptables packages.".into(),
                )
            }
            Backend::Iptables => {
                let list = &firewall::list_commands(self.backend)[0];
                if !matches!(self.runner.run(list, TOOL_TIMEOUT), Ok(o) if o.code == 0) {
                    return Err("iptables does not work here. Is it installed?".into());
                }
            }
            _ => {}
        }
        self.release_allowed(allowed);
        Ok(())
    }

    /// A block outlives the settings it was made under. Our table lets the
    /// allowlist through, but not past a rule in another backend.
    fn release_allowed(&self, allowed: &[ipnet::IpNet]) {
        if self.backend == Backend::Netsh {
            return;
        }
        let Ok(list) = firewall::list_blocked(self.backend, &*self.runner) else {
            return;
        };
        let is_allowed = |a: &&String| {
            let ip = firewall::host(a).parse::<IpAddr>();
            ip.is_ok_and(|ip| allowed.iter().any(|net| net.contains(&ip)))
        };
        for a in list.found.iter().filter(is_allowed) {
            let (level, msg) = match firewall::unblock(self.backend, a, &*self.runner) {
                Ok(_) => (
                    "INFO",
                    format!("{a} is allowlisted now; its old block is removed"),
                ),
                Err(e) => (
                    "ERROR",
                    format!("An old block of an allowlisted address stays: {e}"),
                ),
            };
            self.event(level, Some(firewall::host(a)), &msg);
        }
    }

    fn open_ledger(&self, allowed: &[ipnet::IpNet]) -> Result<(), String> {
        let max = self.block_max.max(1) as usize;
        let nft = Nft::new(allowed, max, self.runner.clone());
        let timeout = Duration::from_secs(self.block_timeout.max(1) as u64);
        let ledger = Ledger::open(nft, max, timeout, |ip| {
            allowed.iter().any(|net| net.contains(ip))
        })
        .map_err(|e| format!("the nftables table cannot be written: {e}"))?;
        let mut blocked = lock(&self.blocked);
        for ban in ledger.bans() {
            blocked.insert(ban.ip.to_string(), Some(ban.until));
        }
        self.logger.info(&format!(
            "Firewall: nftables table inet ipsd is in place, {} ban(s) carried over",
            blocked.len()
        ));
        *lock(&self.ledger) = Some(ledger);
        Ok(())
    }

    fn is_refused_flow(&self, flow: &(String, u16, u16)) -> bool {
        lock(&self.refused_flows)
            .get(flow)
            .is_some_and(|until| *until > Instant::now())
    }

    pub fn is_blocked(&self, ip: &str) -> bool {
        let mut b = lock(&self.blocked);
        match b.get(ip) {
            None => false,
            Some(Some(until)) if *until <= Instant::now() => {
                b.remove(ip);
                false
            }
            Some(_) => true,
        }
    }

    fn mark_blocked(&self, ip: &str) {
        let expires = matches!(self.backend, Backend::Ipset | Backend::Nftables);
        let until =
            expires.then(|| Instant::now() + Duration::from_secs(self.block_timeout.max(0) as u64));
        lock(&self.blocked).insert(ip.to_string(), until);
    }

    /// Blocks in force that this process knows of.
    pub fn blocked_now(&self) -> usize {
        let now = Instant::now();
        let b = lock(&self.blocked);
        b.values().filter(|u| u.map_or(true, |t| t > now)).count()
    }

    /// The next hit from `ip`, after `pause`, asks again.
    fn owe(&self, ip: &str, pause: Duration) {
        let now = Instant::now();
        let mut owed = lock(&self.owed);
        if owed.len() >= MAX_REMEMBERED {
            owed.retain(|_, from| now < *from + OWED_TTL);
            if owed.len() >= MAX_REMEMBERED {
                owed.clear();
            }
        }
        owed.insert(ip.to_string(), now + pause);
    }

    /// True once for a source that is owed a block and may be asked for now.
    pub fn take_owed(&self, ip: &str) -> bool {
        let now = Instant::now();
        let mut owed = lock(&self.owed);
        match owed.get(ip) {
            Some(from) if now >= *from => {
                let live = now < *from + OWED_TTL;
                owed.remove(ip);
                live
            }
            _ => false,
        }
    }

    fn event(&self, level: &str, ip: Option<&str>, msg: &str) {
        let fields = Fields {
            src_ip: ip,
            ..Default::default()
        };
        self.logger.event(level, msg, fields);
    }

    fn confirm(&self, r: &Request) -> Proof {
        if r.proven || !self.asks_conntrack() {
            return Proof::Confirmed;
        }
        let cmd = firewall::conntrack_command(&r.ip, r.src_port, &r.dst, r.port);
        match self.runner.run(&cmd, TOOL_TIMEOUT) {
            Ok(o) if o.code == 0 && firewall::handshake_in(&o.stdout) => Proof::Confirmed,
            Ok(o) if o.code == 0 || o.stderr.contains("doesn't exist") => Proof::NoSuchFlow,
            Ok(o) => Proof::Unknown(format!("conntrack: {}", o.stderr.trim())),
            Err(e) => Proof::Unknown(format!("conntrack: {e}")),
        }
    }

    fn ensure_ipset(&self, ip: &str) -> bool {
        let name = firewall::set_name(ip);
        if self
            .ipset_ready
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(name)
        {
            return true;
        }
        let [create, check, insert] =
            firewall::ipset_setup_commands(ip, self.block_timeout, self.block_max);
        let ok = |cmd: &[String]| {
            self.runner
                .run(cmd, TOOL_TIMEOUT)
                .map(|o| o.code == 0)
                .unwrap_or(false)
        };
        if !ok(&create) {
            return false;
        }
        if !ok(&check) && !ok(&insert) {
            return false;
        }
        self.ipset_ready
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name);
        true
    }

    /// ipset, iptables, ip6tables, netsh: one address, one command.
    fn block_one(&self, ip: &str) -> BlockResult {
        if self.backend == Backend::Ipset && !self.ensure_ipset(ip) {
            let set = firewall::set_name(ip);
            return BlockResult::Failed(format!("could not set up ipset {set}"));
        }
        let check = firewall::check_command(self.backend, ip);
        if matches!(self.runner.run(&check, TOOL_TIMEOUT), Ok(o) if o.code == 0) {
            return BlockResult::Already;
        }
        let block = firewall::block_command(self.backend, ip);
        match self.runner.run(&block, TOOL_TIMEOUT) {
            Ok(o) if o.code == 0 => BlockResult::Blocked,
            Ok(o) => BlockResult::Failed(format!("{}: {}", block[0], o.stderr.trim())),
            Err(e) => BlockResult::Failed(e.to_string()),
        }
    }

    /// The thread's work for one batch: proof, firewall, report. Stops
    /// between two requests when `stop` is set; returns how many it left.
    pub fn execute(&self, batch: &[Request], stop: &AtomicBool) -> usize {
        let mut proven: Vec<&Request> = Vec::new();
        // conntrack hung: the others in this batch would hang one by one,
        // and the firewall is not looked after in the meantime.
        let mut hung: Option<String> = None;
        for (done, r) in batch.iter().enumerate() {
            if stop.load(Ordering::SeqCst) {
                return batch.len() - done + proven.len();
            }
            let asked = Instant::now();
            let proof = match &hung {
                Some(why) => Proof::Unknown(why.clone()),
                None => self.confirm(r),
            };
            match proof {
                Proof::Confirmed if self.backend == Backend::Nftables => proven.push(r),
                Proof::Confirmed => self.report(r, self.block_one(&r.ip)),
                Proof::NoSuchFlow => {
                    self.report(r, BlockResult::Refused("no completed TCP connection"))
                }
                Proof::Unknown(why) => {
                    if asked.elapsed() >= TOOL_TIMEOUT {
                        hung = Some(why.clone());
                    }
                    self.report(r, BlockResult::Failed(why));
                }
            }
        }
        if proven.is_empty() {
            return 0;
        }
        let ips: Vec<IpAddr> = proven.iter().filter_map(|r| r.ip.parse().ok()).collect();
        let mut ledger = lock(&self.ledger);
        let Some(ledger) = ledger.as_mut().filter(|_| ips.len() == proven.len()) else {
            let why = BlockResult::Failed("the firewall was not prepared".into());
            proven.iter().for_each(|r| self.report(r, why.clone()));
            return 0;
        };
        let (results, evicted, repaired) = ledger.block(&ips);
        self.repaired(repaired);
        for ip in &evicted {
            lock(&self.blocked).remove(&ip.to_string());
        }
        if !evicted.is_empty() {
            let msg = format!(
                "At IPS_BLOCK_MAX: {} ban(s) ended early to make room",
                evicted.len()
            );
            self.event("WARNING", None, &msg);
        }
        for (r, result) in proven.iter().zip(results) {
            self.report(r, result);
        }
        0
    }

    fn report(&self, r: &Request, result: BlockResult) {
        let ip = r.ip.as_str();
        match result {
            BlockResult::Blocked => {
                self.mark_blocked(ip);
                let fields = Fields {
                    src_ip: Some(ip),
                    attack: Some(&r.attack),
                    port: Some(r.port),
                    response_time: Some(r.response_time + r.asked.elapsed().as_secs_f64()),
                };
                let msg = format!("Blocked IP: {ip}");
                self.logger.event("BLOCK", &msg, fields);
            }
            BlockResult::Already => {
                // Its end is the ledger's, not a new one.
                if !self.is_blocked(ip) {
                    self.mark_blocked(ip);
                }
            }
            BlockResult::Refused(why) => {
                self.refused.fetch_add(1, Ordering::Relaxed);
                let now = Instant::now();
                {
                    let mut flows = lock(&self.refused_flows);
                    if flows.len() >= MAX_REMEMBERED {
                        flows.retain(|_, until| *until > now);
                        if flows.len() >= MAX_REMEMBERED {
                            flows.clear();
                        }
                    }
                    flows.insert(r.flow(), now + REFUSED_TTL);
                }
                self.owe(ip, Duration::ZERO);
                if lock(&self.quiet_refused).allow(now) {
                    let msg = format!("Not blocking {ip}: {why} (possible spoofed source)");
                    self.event("INFO", Some(ip), &msg);
                }
            }
            BlockResult::Failed(why) => self.fail(ip, &why),
        }
    }

    fn fail(&self, ip: &str, why: &str) {
        self.failed.fetch_add(1, Ordering::Relaxed);
        self.owe(ip, RETRY_AFTER);
        if lock(&self.quiet_failed).allow(Instant::now()) {
            let msg = format!("Failed to block IP: {ip}: {why}");
            self.event("ERROR", Some(ip), &msg);
        }
    }

    fn repaired(&self, bans: Option<usize>) {
        if let Some(n) = bans {
            let msg = format!(
                "Firewall repaired: ipsd's nftables table was missing or changed; \
                 it is back with {n} ban(s)"
            );
            self.event("WARNING", None, &msg);
        }
    }

    /// Compare the kernel's table with the ledger, and mend it.
    fn reconcile(&self) {
        let mut ledger = lock(&self.ledger);
        let Some(ledger) = ledger.as_mut() else {
            return;
        };
        match ledger.reconcile() {
            Ok(r) => {
                if self.check_failed.swap(false, Ordering::Relaxed) {
                    self.event("INFO", None, "The firewall can be checked again");
                }
                self.repaired(r.repaired);
                for ip in &r.released {
                    lock(&self.blocked).remove(&ip.to_string());
                }
                if !r.released.is_empty() {
                    let n = r.released.len();
                    let msg = format!("{n} ban(s) were removed by hand and can be made again");
                    self.event("INFO", None, &msg);
                }
            }
            Err(e) => {
                self.unchecked.fetch_add(1, Ordering::Relaxed);
                if !self.check_failed.swap(true, Ordering::Relaxed) {
                    let msg = format!("The firewall could not be checked: {e}");
                    self.event("ERROR", None, &msg);
                }
            }
        }
    }

    /// Say how many lines were held back.
    fn tell_hidden(&self, all: bool) {
        let now = Instant::now();
        if let Some(n) = lock(&self.quiet_failed).due(now, all) {
            let msg = format!("Failed to block: {n} more request(s) since the lines above");
            self.event("ERROR", None, &msg);
        }
        if let Some(n) = lock(&self.quiet_refused).due(now, all) {
            let msg = format!(
                "Not blocking: {n} more request(s) without a completed TCP connection \
                 (possible spoofed sources)"
            );
            self.event("INFO", None, &msg);
        }
    }
}

/// The queue and its thread.
pub struct Blocker {
    pub core: Arc<Core>,
    tx: Mutex<Option<SyncSender<Request>>>,
    pending: Arc<AtomicUsize>,
    /// Requests dropped because the queue was full.
    pub dropped: AtomicUsize,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

/// The thread: take what is waiting, up to a batch, and work through it.
fn run(core: &Core, rx: &Receiver<Request>, pending: &AtomicUsize, stop: &AtomicBool) {
    let mut next = Instant::now() + RECONCILE;
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(first) => {
                let mut batch = vec![first];
                batch.extend(rx.try_iter().take(BATCH - 1));
                #[cfg(feature = "fault")]
                if batch.iter().any(|r| r.attack == "KILL-BLOCKER") {
                    return;
                }
                let left = core.execute(&batch, stop);
                pending.fetch_sub(batch.len() - left, Ordering::SeqCst);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if stop.load(Ordering::SeqCst) {
            return;
        }
        if Instant::now() >= next {
            core.reconcile();
            core.tell_hidden(false);
            next = Instant::now() + RECONCILE;
        }
    }
}

impl Blocker {
    pub fn start(core: Core) -> Blocker {
        Self::start_bounded(core, QUEUE_MAX)
    }

    pub fn start_bounded(core: Core, capacity: usize) -> Blocker {
        let core = Arc::new(core);
        let (tx, rx) = sync_channel(capacity);
        let pending = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (c, p, s) = (core.clone(), pending.clone(), stop.clone());
        let thread = std::thread::Builder::new()
            .name("ips-blocker".into())
            .spawn(move || run(&c, &rx, &p, &s))
            .expect("spawn blocker thread");
        Blocker {
            core,
            tx: Mutex::new(Some(tx)),
            pending,
            dropped: AtomicUsize::new(0),
            stop,
            thread: Mutex::new(Some(thread)),
        }
    }

    /// Ask for a block; returns at once. Already blocked: nothing to do.
    pub fn block(&self, r: Request) {
        if self.core.is_blocked(&r.ip) {
            return;
        }
        if !r.proven && self.core.is_refused_flow(&r.flow()) {
            // Another connection of the same source may still be real.
            self.core.owe(&r.ip, Duration::ZERO);
            return;
        }
        let tx = lock(&self.tx);
        let Some(tx) = tx.as_ref() else {
            return;
        };
        self.pending.fetch_add(1, Ordering::SeqCst);
        let r = match tx.try_send(r) {
            Ok(()) => return,
            Err(TrySendError::Disconnected(_)) => {
                self.pending.fetch_sub(1, Ordering::SeqCst);
                return; // `alive` reports it
            }
            Err(TrySendError::Full(r)) => r,
        };
        self.pending.fetch_sub(1, Ordering::SeqCst);
        self.core.owe(&r.ip, Duration::ZERO);
        self.core.failed.fetch_add(1, Ordering::Relaxed);
        let n = self.dropped.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 || n % 1000 == 0 {
            let msg = format!("Block queue full; dropped {n} block request(s) so far");
            self.core.event("WARNING", Some(&r.ip), &msg);
        }
    }

    /// False once the blocker thread has died. After `stop` it is not asked.
    pub fn alive(&self) -> bool {
        lock(&self.thread)
            .as_ref()
            .is_some_and(|t| !t.is_finished())
    }

    /// Wait for queued blocks, up to `timeout`. False if they did not finish.
    pub fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while self.pending.load(Ordering::SeqCst) > 0 && self.alive() {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    }

    /// Work through the queue for up to `timeout`, then give up on the rest
    /// and say how much that was.
    pub fn stop(&self, timeout: Duration) {
        self.flush(timeout);
        self.stop.store(true, Ordering::SeqCst);
        lock(&self.tx).take();
        if let Some(t) = lock(&self.thread).take() {
            let _ = t.join();
        }
        let left = self.pending.load(Ordering::SeqCst);
        if left > 0 {
            self.core.failed.fetch_add(left as u64, Ordering::Relaxed);
            let msg = format!("Failed to block: {left} request(s) were still waiting at the end");
            self.core.event("ERROR", None, &msg);
        }
        self.core.tell_hidden(true);
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::firewall::Output;

    /// Records every command; answers by the first word that matches.
    pub struct Fake {
        pub calls: Mutex<Vec<String>>,
        pub answers: Vec<(&'static str, i32, &'static str)>,
    }

    impl Runner for Fake {
        fn feed(&self, cmd: &[String], input: &str, _t: Duration) -> std::io::Result<Output> {
            let line = format!("{} {input}", cmd.join(" ")).trim_end().to_string();
            self.calls.lock().unwrap().push(line.clone());
            for (prefix, code, stdout) in &self.answers {
                if line.starts_with(prefix) {
                    return Ok(Output {
                        code: *code,
                        stdout: stdout.to_string(),
                        stderr: String::new(),
                    });
                }
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "not installed",
            ))
        }
    }

    fn core(
        backend: Backend,
        conntrack: &str,
        answers: Vec<(&'static str, i32, &'static str)>,
    ) -> (Core, Arc<Fake>) {
        let fake = Arc::new(Fake {
            calls: Mutex::new(vec![]),
            answers,
        });
        let logger = Arc::new(Logger::new(None, false));
        (
            Core::new(backend, conntrack, 60, 100, fake.clone(), logger),
            fake,
        )
    }

    static GO: AtomicBool = AtomicBool::new(false);

    fn req(ip: &str) -> Request {
        Request {
            ip: ip.into(),
            attack: "SQL Injection".into(),
            port: 80,
            response_time: 0.001,
            dst: "192.0.2.1".into(),
            src_port: 40000,
            proven: false,
            asked: Instant::now(),
        }
    }

    #[test]
    fn conntrack_is_asked_about_the_matching_flow() {
        let fake = Arc::new(Fake {
            calls: Mutex::new(vec![]),
            answers: vec![
                ("conntrack", 0, ""),
                ("iptables -C", 1, ""),
                ("iptables -I", 0, ""),
            ],
        });
        let c = Core::new(
            Backend::Iptables,
            "auto",
            60,
            100,
            fake.clone(),
            Arc::new(Logger::new(None, false)),
        );
        c.execute(&[req("192.0.2.9")], &GO);
        let calls = fake.calls.lock().unwrap().clone();
        assert_eq!(
            calls[0],
            "conntrack -G -p tcp -s 192.0.2.9 -d 192.0.2.1 --sport 40000 --dport 80"
        );
        // That connection is not asked about again; another one is, at once.
        assert!(c.is_refused_flow(&("192.0.2.9".into(), 40000, 80)));
        assert!(!c.is_refused_flow(&("192.0.2.9".into(), 40001, 80)));
        assert!(c.take_owed("192.0.2.9") && !c.take_owed("192.0.2.9"));
        // Nor is it about a source whose handshake ipsd saw.
        let seen = Request {
            proven: true,
            ..req("192.0.2.9")
        };
        let b = Blocker::start(c);
        b.block(req("192.0.2.9")); // refused a moment ago: not asked again
        b.block(seen);
        b.flush(Duration::from_secs(2));
        let calls = fake.calls.lock().unwrap().clone();
        assert_eq!(
            calls.iter().filter(|c| c.starts_with("conntrack")).count(),
            1
        );
        assert!(b.core.is_blocked("192.0.2.9"));
    }

    #[test]
    fn a_full_queue_drops_instead_of_growing() {
        let fake = Arc::new(Fake {
            calls: Mutex::new(vec![]),
            answers: vec![("iptables -C", 1, ""), ("iptables -I", 0, "")],
        });
        let b = Blocker::start_bounded(
            Core::new(
                Backend::Iptables,
                "off",
                60,
                100,
                fake,
                Arc::new(Logger::new(None, false)),
            ),
            0,
        );
        for i in 0..200u32 {
            b.block(req(&format!("198.51.{}.{}", i / 250, i % 250)));
        }
        assert!(b.dropped.load(Ordering::SeqCst) >= 1);
        assert!(!lock(&b.core.owed).is_empty(), "their next hit asks again");
        // So does another packet of a connection that conntrack did not know.
        let again = req("192.0.2.77");
        b.core.report(&again, BlockResult::Refused("test"));
        assert!(b.core.take_owed("192.0.2.77"));
        b.block(again);
        assert!(b.core.take_owed("192.0.2.77"));
        b.stop(Duration::from_secs(2));
    }

    const EST: &str = "tcp 6 431999 ESTABLISHED src=192.0.2.9 dst=192.0.2.1 [ASSURED]\n";

    #[test]
    fn conntrack_proof_then_block() {
        let (c, f) = core(
            Backend::Iptables,
            "auto",
            vec![
                ("conntrack", 0, EST),
                ("iptables -C", 1, ""),
                ("iptables -I", 0, ""),
            ],
        );
        c.execute(&[req("192.0.2.9")], &GO);
        assert!(c.is_blocked("192.0.2.9"));
        let calls = f.calls.lock().unwrap();
        assert_eq!(calls.len(), 3);
        assert!(calls[2].starts_with("iptables -I INPUT 1 -s 192.0.2.9"));
    }

    #[test]
    fn no_flow_no_block() {
        let (c, f) = core(
            Backend::Iptables,
            "auto",
            vec![("conntrack", 0, ""), ("iptables", 0, "")],
        );
        c.execute(&[req("192.0.2.9")], &GO);
        assert!(!c.is_blocked("192.0.2.9"));
        assert_eq!(f.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn without_an_answer_from_conntrack_nothing_is_blocked() {
        for check in ["auto", "on"] {
            let (c, f) = core(Backend::Iptables, check, vec![("iptables", 0, "")]);
            assert!(c.prepare(&[]).is_err(), "and ipsd does not start");
            c.execute(&[req("192.0.2.9")], &GO);
            assert!(!c.is_blocked("192.0.2.9"));
            assert_eq!(c.failed.load(Ordering::Relaxed), 1);
            let calls = f.calls.lock().unwrap();
            assert!(calls.iter().all(|l| !l.starts_with("iptables")));
        }
        // It answers, with something that is no answer.
        let answers = vec![
            ("conntrack", 1, "Operation not permitted"),
            ("iptables", 0, ""),
        ];
        let (c, _) = core(Backend::Iptables, "auto", answers);
        assert!(c.prepare(&[]).is_err());
        c.execute(&[req("192.0.2.9")], &GO);
        assert!(!c.is_blocked("192.0.2.9"));
        assert_eq!(c.failed.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn it_does_not_start_when_its_own_tools_do_not_work() {
        for backend in [Backend::Nftables, Backend::Ipset, Backend::Iptables] {
            assert!(core(backend, "off", vec![]).0.prepare(&[]).is_err());
        }
        let (c, _) = core(Backend::Iptables, "off", vec![("iptables", 0, "")]);
        assert!(c.prepare(&[]).is_ok());
    }

    #[test]
    fn an_allowlisted_address_is_let_out_of_every_backend() {
        let set = "Name: ips-block\nMembers:\n192.0.2.9 timeout 5\n192.0.2.10 timeout 5\n";
        let answers = vec![
            ("ipset list ips-block6", 1, ""),
            ("ipset list", 0, set),
            ("ipset", 0, ""),
            ("iptables", 0, ""),
        ];
        let (c, f) = core(Backend::Ipset, "off", answers);
        c.prepare(&["192.0.2.9/32".parse().unwrap()]).unwrap();
        let calls = f.calls.lock().unwrap();
        let removed: Vec<_> = calls
            .iter()
            .filter(|l| l.starts_with("ipset del"))
            .collect();
        assert_eq!(removed, ["ipset del ips-block 192.0.2.9"]);
    }

    #[test]
    fn a_hung_conntrack_is_waited_for_once_in_a_batch() {
        struct Hung(AtomicUsize);
        impl Runner for Hung {
            fn feed(&self, _: &[String], _: &str, t: Duration) -> std::io::Result<Output> {
                self.0.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(t);
                Err(std::io::ErrorKind::TimedOut.into())
            }
        }
        let runner = Arc::new(Hung(AtomicUsize::new(0)));
        let logger = Arc::new(Logger::new(None, false));
        let c = Core::new(Backend::Iptables, "on", 60, 100, runner.clone(), logger);
        c.execute(&[req("192.0.2.7"), req("192.0.2.8"), req("192.0.2.9")], &GO);
        assert_eq!(runner.0.load(Ordering::SeqCst), 1);
        assert_eq!(c.failed.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn a_check_that_fails_is_counted_as_one() {
        struct Breaks(AtomicBool);
        impl Runner for Breaks {
            fn feed(&self, c: &[String], _: &str, _: Duration) -> std::io::Result<Output> {
                let list = if c[1] == "-j" {
                    r#"{"nftables": []}"#
                } else {
                    "rules"
                };
                Ok(Output {
                    code: self.0.load(Ordering::SeqCst) as i32,
                    stdout: list.into(),
                    stderr: String::new(),
                })
            }
        }
        let runner = Arc::new(Breaks(AtomicBool::new(false)));
        let logger = Arc::new(Logger::new(None, false));
        let c = Core::new(Backend::Nftables, "off", 60, 100, runner.clone(), logger);
        c.prepare(&[]).unwrap();
        runner.0.store(true, Ordering::SeqCst);
        c.reconcile();
        assert_eq!(c.unchecked.load(Ordering::Relaxed), 1);
        assert_eq!(
            c.failed.load(Ordering::Relaxed),
            0,
            "no block was asked for"
        );
    }

    #[test]
    fn a_ban_that_made_room_can_be_made_again() {
        let answers = vec![("nft -j", 0, r#"{"nftables": []}"#), ("nft", 0, "rules")];
        let (mut c, _) = core(Backend::Nftables, "off", answers);
        c.block_max = 1;
        c.prepare(&[]).unwrap();
        c.execute(&[req("192.0.2.8")], &GO);
        c.execute(&[req("192.0.2.9")], &GO);
        assert!(c.is_blocked("192.0.2.9") && !c.is_blocked("192.0.2.8"));
    }

    #[test]
    fn a_failed_block_is_owed_until_it_works() {
        let (c, _) = core(Backend::Iptables, "off", vec![("iptables", 1, "")]);
        c.execute(&[req("192.0.2.9")], &GO);
        assert!(!c.is_blocked("192.0.2.9"));
        assert!(!c.take_owed("192.0.2.9"), "not for every packet");
        c.owe("192.0.2.9", Duration::ZERO);
        assert!(c.take_owed("192.0.2.9"));
        for i in 0..2 * MAX_REMEMBERED {
            c.owe(&format!("s{i}"), Duration::ZERO);
        }
        assert!(lock(&c.owed).len() <= MAX_REMEMBERED);
    }

    #[test]
    fn nftables_blocks_a_batch_in_one_transaction() {
        let (c, f) = core(Backend::Nftables, "off", vec![("nft", 0, "chain")]);
        // `nft -j list set` answers "chain" here too, which is no list.
        assert!(c.prepare(&[]).is_err());
        let answers = vec![("nft -j", 0, r#"{"nftables": []}"#), ("nft", 0, "chain")];
        let (c, f2) = core(Backend::Nftables, "off", answers);
        drop(f);
        c.prepare(&["203.0.113.0/24".parse().unwrap()]).unwrap();
        f2.calls.lock().unwrap().clear();
        c.execute(&[req("192.0.2.9"), req("2001:db8::9")], &GO);
        assert!(c.is_blocked("192.0.2.9") && c.is_blocked("2001:db8::9"));
        let calls = f2.calls.lock().unwrap();
        assert_eq!(calls.iter().filter(|l| l.starts_with("nft -f")).count(), 1);
        let bans = calls.last().unwrap();
        assert!(bans.contains("ban4 { 192.0.2.9 timeout 60s"), "{calls:?}");
        assert!(bans.contains("ban6 { 2001:db8::9 timeout 60s"));
    }

    #[test]
    fn repeated_lines_are_counted_not_written() {
        let (mut q, now) = (Quiet::default(), Instant::now());
        assert_eq!((0..50).filter(|_| q.allow(now)).count(), 10);
        assert_eq!(q.due(now, false), None);
        assert_eq!(q.due(now + MINUTE, false), Some(40));
        assert_eq!(q.due(now, true), None);
        assert!(q.allow(now), "a new minute");
    }

    #[test]
    fn stopping_is_quick_and_counts_what_it_leaves() {
        struct Slow;
        impl Runner for Slow {
            fn feed(&self, _: &[String], _: &str, _: Duration) -> std::io::Result<Output> {
                std::thread::sleep(Duration::from_millis(20));
                Ok(Output::default())
            }
        }
        let logger = Arc::new(Logger::new(None, false));
        let b = Blocker::start(Core::new(
            Backend::Iptables,
            "auto",
            60,
            100,
            Arc::new(Slow),
            logger,
        ));
        for i in 0..200 {
            b.block(req(&format!("198.51.100.{i}")));
        }
        let begin = Instant::now();
        b.stop(Duration::from_millis(100));
        assert!(begin.elapsed() < Duration::from_millis(500));
        let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
        assert!(n(&b.core.failed) > 100);
        assert_eq!(n(&b.core.failed) + n(&b.core.refused), 200);
    }

    #[test]
    fn existing_rule_is_not_duplicated() {
        let (c, f) = core(Backend::Iptables, "off", vec![("iptables -C", 0, "")]);
        c.execute(&[req("192.0.2.9")], &GO);
        assert!(c.is_blocked("192.0.2.9"));
        assert!(!f.calls.lock().unwrap().iter().any(|l| l.contains(" -I ")));
    }

    #[test]
    fn ipset_setup_runs_once_per_family() {
        let (c, f) = core(
            Backend::Ipset,
            "off",
            vec![
                ("ipset create", 0, ""),
                ("iptables -C", 1, ""),
                ("ip6tables -C", 0, ""),
                ("iptables -I", 0, ""),
                ("ipset test", 1, ""),
                ("ipset add", 0, ""),
            ],
        );
        c.execute(&[req("192.0.2.9")], &GO);
        c.execute(&[req("192.0.2.10")], &GO);
        c.execute(&[req("2001:db8::9")], &GO);
        let calls = f.calls.lock().unwrap();
        assert_eq!(
            calls
                .iter()
                .filter(|l| l.starts_with("ipset create ips-block "))
                .count(),
            1
        );
        assert_eq!(
            calls
                .iter()
                .filter(|l| l.starts_with("ipset create ips-block6 "))
                .count(),
            1
        );
        assert_eq!(
            calls
                .iter()
                .filter(|l| l.starts_with("iptables -I"))
                .count(),
            1
        );
        assert!(
            !calls.iter().any(|l| l.starts_with("ip6tables -I")),
            "v6 rule existed"
        );
        assert_eq!(
            calls.iter().filter(|l| l.starts_with("ipset add")).count(),
            3
        );
    }

    #[test]
    fn queue_skips_what_is_already_blocked() {
        let fake = Arc::new(Fake {
            calls: Mutex::new(vec![]),
            answers: vec![("iptables -C", 1, ""), ("iptables -I", 0, "")],
        });
        let b = Blocker::start(Core::new(
            Backend::Iptables,
            "off",
            60,
            100,
            fake.clone(),
            Arc::new(Logger::new(None, false)),
        ));
        b.block(req("192.0.2.9"));
        assert!(b.flush(Duration::from_secs(2)));
        b.block(req("192.0.2.9"));
        b.stop(Duration::from_secs(2));
        assert_eq!(
            fake.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|l| l.contains(" -I "))
                .count(),
            1
        );
    }
}

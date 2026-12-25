//! The response side: block requests go on a queue to one thread, so a slow
//! firewall never stalls inspection. For every request that thread
//!
//! * makes sure that the source is real: ipsd saw it complete the handshake
//!   (`flows.rs`), or conntrack knows the very connection that matched
//!   (`conntrack.rs`);
//! * hands it to the firewall, a whole batch in one transaction (`ledger.rs`);
//! * logs what the firewall answered. `BLOCK` means the kernel took it.
//!
//! A source that should be blocked and is not stays *owed*: its next
//! detection asks again, instead of having to reach the threshold once more.

use crate::conntrack::{self, Proof};
use crate::ledger::{Batch, BlockResult, Ledger};
use crate::logger::{Fields, Logger};
use crate::nft::Nft;
use crate::tool::{self, Runner};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Bounded: a spray of forged sources would otherwise grow the queue without
/// limit, each request a conntrack run with real blocks waiting behind it.
/// Overflow is dropped and counted.
const QUEUE_MAX: usize = 1024;
const BATCH_MAX: usize = 256;
/// How often the kernel's table is compared with the ledger.
const RECONCILE: Duration = Duration::from_secs(10);

/// How long a connection that conntrack did not know is not asked about
/// again. Not per address: one forged packet every 30 seconds would shield
/// the real attacker at that address.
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

/// Forget what is over, or else everything: these lists come from the network.
fn make_room<K>(map: &mut HashMap<K, Instant>, live: impl Fn(&Instant) -> bool) {
    if map.len() >= MAX_REMEMBERED {
        map.retain(|_, at| live(at));
    }
    if map.len() >= MAX_REMEMBERED {
        map.clear();
    }
}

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

/// How to ban.
pub struct Settings {
    /// Ask conntrack about a source whose handshake ipsd did not see.
    pub ask_conntrack: bool,
    pub timeout: Duration,
    /// Bans at one time.
    pub max: usize,
    pub allowed: Vec<ipnet::IpNet>,
}

/// Everything but the queue.
pub struct Core {
    ask_conntrack: bool,
    timeout: Duration,
    runner: Arc<dyn Runner>,
    logger: Arc<Logger>,
    ledger: Mutex<Ledger<Nft>>,
    /// Address -> when the ban ends. The ledger knows too, but is locked
    /// while `nft` runs, and this is asked for every detection.
    blocked: Mutex<HashMap<String, Instant>>,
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
    /// Make sure blocking can work, before anything claims that it does:
    /// conntrack answers, and the table is in place with the bans that an
    /// earlier run left, less those of addresses that are allowlisted by now.
    pub fn open(
        settings: Settings,
        runner: Arc<dyn Runner>,
        logger: Arc<Logger>,
    ) -> Result<Core, String> {
        let Settings {
            ask_conntrack,
            timeout,
            max,
            allowed,
        } = settings;
        if ask_conntrack {
            conntrack::works(&*runner).map_err(|why| {
                format!(
                    "conntrack cannot be asked whether a source is real: {why}\n  \
                     Install the conntrack package. IPS_CONNTRACK_CHECK=off blocks without asking,\n  \
                     and then anyone who can forge packets chooses who gets blocked."
                )
            })?;
        }
        let nft = Nft::new(&allowed, max, runner.clone());
        let is_allowed = |ip: &IpAddr| allowed.iter().any(|net| net.contains(ip));
        let ledger = Ledger::open(nft, max, timeout, is_allowed)
            .map_err(|e| format!("the nftables table cannot be written: {e}"))?;
        let blocked: HashMap<String, Instant> = (ledger.bans().iter())
            .map(|ban| (ban.ip.to_string(), ban.until))
            .collect();
        logger.info(&format!(
            "Firewall: nftables table inet ipsd is in place, {} ban(s) carried over",
            blocked.len()
        ));
        Ok(Core {
            ask_conntrack,
            timeout,
            runner,
            logger,
            ledger: Mutex::new(ledger),
            blocked: Mutex::new(blocked),
            refused_flows: Mutex::new(HashMap::new()),
            owed: Mutex::new(HashMap::new()),
            quiet_refused: Mutex::default(),
            quiet_failed: Mutex::default(),
            refused: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            unchecked: AtomicU64::new(0),
            check_failed: AtomicBool::new(false),
        })
    }

    fn is_refused_flow(&self, flow: &(String, u16, u16)) -> bool {
        lock(&self.refused_flows)
            .get(flow)
            .is_some_and(|until| *until > Instant::now())
    }

    pub fn is_blocked(&self, ip: &str) -> bool {
        lock(&self.blocked)
            .get(ip)
            .is_some_and(|until| *until > Instant::now())
    }

    fn mark_blocked(&self, ip: &str) {
        let now = Instant::now();
        lock(&self.blocked).insert(ip.to_string(), now + self.timeout);
    }

    /// Blocks in force that this process knows of.
    pub fn blocked_now(&self) -> usize {
        let now = Instant::now();
        let mut blocked = lock(&self.blocked);
        blocked.retain(|_, until| *until > now);
        blocked.len()
    }

    /// The next detection from `ip`, after `pause`, asks again.
    fn owe(&self, ip: &str, pause: Duration) {
        let now = Instant::now();
        let mut owed = lock(&self.owed);
        make_room(&mut owed, |from| now < *from + OWED_TTL);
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
        if r.proven || !self.ask_conntrack {
            return Proof::Confirmed;
        }
        conntrack::ask(&*self.runner, &r.ip, r.src_port, &r.dst, r.port)
    }

    /// The thread's work for one batch: proof, firewall, report. Stops
    /// between two requests when `stop` is set; returns how many it left.
    fn execute(&self, batch: &[Request], stop: &AtomicBool) -> usize {
        let mut proven: Vec<(&Request, IpAddr)> = Vec::new();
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
                Proof::Confirmed => match r.ip.parse() {
                    Ok(ip) => proven.push((r, ip)),
                    Err(_) => self.fail(&r.ip, "not an address"),
                },
                Proof::NoSuchFlow => self.refuse(r),
                Proof::Unknown(why) => {
                    if asked.elapsed() >= tool::TIMEOUT {
                        hung = Some(why.clone());
                    }
                    self.fail(&r.ip, &why);
                }
            }
        }
        if proven.is_empty() {
            return 0;
        }
        let ips: Vec<IpAddr> = proven.iter().map(|(_, ip)| *ip).collect();
        let Batch {
            results,
            evicted,
            repaired,
        } = lock(&self.ledger).block(&ips);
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
        for ((r, _), result) in proven.iter().zip(results) {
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
            BlockResult::Already => {}
            BlockResult::Failed(why) => self.fail(ip, &why),
        }
    }

    /// Conntrack does not know the connection as a completed one.
    fn refuse(&self, r: &Request) {
        self.refused.fetch_add(1, Ordering::Relaxed);
        let (ip, now) = (r.ip.as_str(), Instant::now());
        {
            let mut flows = lock(&self.refused_flows);
            make_room(&mut flows, |until| *until > now);
            flows.insert(r.flow(), now + REFUSED_TTL);
        }
        self.owe(ip, Duration::ZERO);
        if lock(&self.quiet_refused).allow(now) {
            let msg =
                format!("Not blocking {ip}: no completed TCP connection (possible spoofed source)");
            self.event("INFO", Some(ip), &msg);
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
        let checked = lock(&self.ledger).reconcile();
        match checked {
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
    dropped: AtomicUsize,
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
                batch.extend(rx.try_iter().take(BATCH_MAX - 1));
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

    fn start_bounded(core: Core, capacity: usize) -> Blocker {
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
    use crate::tool::Output;

    const NO_BANS: &str = r#"{"nftables": []}"#;
    /// A firewall that takes everything.
    pub const NFT: [(&str, i32, &str); 2] = [("nft -j", 0, NO_BANS), ("nft", 0, "rules")];

    /// Records every command; answers by the first beginning that matches. A
    /// tool without an answer is not installed.
    pub struct Fake {
        calls: Mutex<Vec<String>>,
        answers: Vec<(&'static str, i32, &'static str)>,
        /// Every tool fails.
        pub broken: AtomicBool,
    }

    impl Fake {
        pub fn new(answers: &[(&'static str, i32, &'static str)]) -> Fake {
            Fake {
                calls: Mutex::default(),
                answers: answers.to_vec(),
                broken: AtomicBool::new(false),
            }
        }

        pub fn calls(&self) -> Vec<String> {
            lock(&self.calls).clone()
        }

        /// The transactions that ban `ip`.
        pub fn bans(&self, ip: &str) -> usize {
            let ban = format!("{{ {ip} timeout ");
            self.calls().iter().filter(|c| c.contains(&ban)).count()
        }
    }

    impl Runner for Fake {
        fn feed(&self, cmd: &[String], input: &str, _: Duration) -> std::io::Result<Output> {
            let line = format!("{} {input}", cmd.join(" ")).trim_end().to_string();
            let answer = self.answers.iter().find(|(a, _, _)| line.starts_with(a));
            lock(&self.calls).push(line.clone());
            let (_, code, text) = *answer.ok_or(std::io::ErrorKind::NotFound)?;
            let code = if self.broken.load(Ordering::SeqCst) {
                1
            } else {
                code
            };
            let (stdout, stderr) = if code == 0 { (text, "") } else { ("", text) };
            Ok(Output {
                code,
                stdout: stdout.into(),
                stderr: stderr.into(),
            })
        }
    }

    fn open(ask_conntrack: bool, max: usize, runner: Arc<dyn Runner>) -> Result<Core, String> {
        let settings = Settings {
            ask_conntrack,
            timeout: Duration::from_secs(60),
            max,
            allowed: vec!["203.0.113.0/24".parse().unwrap()],
        };
        Core::open(settings, runner, Arc::new(Logger::new(None, false)))
    }

    /// Conntrack is not asked, and the firewall takes everything.
    pub fn core() -> (Core, Arc<Fake>) {
        let fake = Arc::new(Fake::new(&NFT));
        (open(false, 100, fake.clone()).unwrap(), fake)
    }

    /// Conntrack works, and says this about every connection.
    fn core_asking(code: i32, text: &'static str) -> (Core, Arc<Fake>) {
        let tools = [
            ("conntrack -C", 0, "7"),
            ("conntrack -G", code, text),
            NFT[0],
            NFT[1],
        ];
        let fake = Arc::new(Fake::new(&tools));
        (open(true, 100, fake.clone()).unwrap(), fake)
    }

    fn count(c: &AtomicU64) -> u64 {
        c.load(Ordering::Relaxed)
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
        let (c, fake) = core_asking(0, "");
        let asked = || {
            let calls = fake.calls();
            calls
                .iter()
                .filter(|c| c.starts_with("conntrack -G"))
                .count()
        };
        c.execute(&[req("192.0.2.9")], &GO);
        assert_eq!((asked(), fake.bans("192.0.2.9")), (1, 0));
        assert!(!c.is_blocked("192.0.2.9"));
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
        assert_eq!(asked(), 1);
        assert!(b.core.is_blocked("192.0.2.9"));
    }

    #[test]
    fn a_full_queue_drops_instead_of_growing() {
        let b = Blocker::start_bounded(core().0, 0);
        for i in 0..200u32 {
            b.block(req(&format!("198.51.{}.{}", i / 250, i % 250)));
        }
        assert!(b.dropped.load(Ordering::SeqCst) >= 1);
        assert!(!lock(&b.core.owed).is_empty(), "their next hit asks again");
        // So does another packet of a connection that conntrack did not know.
        let again = req("192.0.2.77");
        b.core.refuse(&again);
        assert!(b.core.take_owed("192.0.2.77"));
        b.block(again);
        assert!(b.core.take_owed("192.0.2.77"));
        b.stop(Duration::from_secs(2));
    }

    #[test]
    fn conntrack_proof_then_block() {
        let flow = "tcp 6 431999 ESTABLISHED src=192.0.2.9 dst=192.0.2.1 [ASSURED]\n";
        let (c, fake) = core_asking(0, flow);
        c.execute(&[req("192.0.2.9")], &GO);
        assert!(c.is_blocked("192.0.2.9"));
        assert_eq!(fake.bans("192.0.2.9"), 1);
    }

    #[test]
    fn without_an_answer_from_conntrack_nothing_is_blocked() {
        let (c, fake) = core_asking(1, "Operation not permitted");
        c.execute(&[req("192.0.2.9")], &GO);
        assert!(!c.is_blocked("192.0.2.9"));
        assert_eq!((count(&c.failed), fake.bans("192.0.2.9")), (1, 0));
    }

    #[test]
    fn it_does_not_start_when_its_own_tools_do_not_work() {
        let start = |ask, tools: &[_]| open(ask, 100, Arc::new(Fake::new(tools)));
        assert!(start(false, &NFT).is_ok());
        let why = start(true, &NFT).err().unwrap();
        assert!(why.contains("conntrack"), "{why}");
        let denied = ("conntrack", 1, "Operation not permitted");
        let why = start(true, &[denied, NFT[0], NFT[1]]).err().unwrap();
        assert!(why.contains("Operation not permitted"), "{why}");
        assert!(start(false, &[]).is_err(), "no nft");
        assert!(start(false, &[("nft", 1, "no")]).is_err());
        assert!(start(false, &[("nft", 0, "no list")]).is_err());
    }

    #[test]
    fn bans_are_carried_over_but_not_those_of_the_allowlist() {
        let left = r#"{"nftables": [{"set": {"elem": ["192.0.2.9", "203.0.113.7"]}}]}"#;
        let fake = Arc::new(Fake::new(&[("nft -j", 0, left), ("nft", 0, "rules")]));
        let c = open(false, 100, fake.clone()).unwrap();
        assert!(c.is_blocked("192.0.2.9") && !c.is_blocked("203.0.113.7"));
        assert_eq!((fake.bans("192.0.2.9"), fake.bans("203.0.113.7")), (1, 0));
        assert_eq!(c.blocked_now(), 1);
    }

    #[test]
    fn a_hung_conntrack_is_waited_for_once_in_a_batch() {
        struct Hung(Fake, AtomicUsize);
        impl Runner for Hung {
            fn feed(&self, cmd: &[String], s: &str, t: Duration) -> std::io::Result<Output> {
                if cmd[..2] != ["conntrack", "-G"] {
                    return self.0.feed(cmd, s, t);
                }
                self.1.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(t);
                Err(std::io::ErrorKind::TimedOut.into())
            }
        }
        let fake = Fake::new(&[("conntrack", 0, "7"), NFT[0], NFT[1]]);
        let hung = Arc::new(Hung(fake, AtomicUsize::new(0)));
        let c = open(true, 100, hung.clone()).unwrap();
        c.execute(&[req("192.0.2.7"), req("192.0.2.8"), req("192.0.2.9")], &GO);
        assert_eq!(hung.1.load(Ordering::SeqCst), 1);
        assert_eq!(count(&c.failed), 3);
    }

    #[test]
    fn a_check_that_fails_is_counted_as_one() {
        let (c, fake) = core();
        fake.broken.store(true, Ordering::SeqCst);
        c.reconcile();
        let counted = (count(&c.unchecked), count(&c.failed));
        assert_eq!(counted, (1, 0), "no block was asked for");
    }

    #[test]
    fn a_ban_that_made_room_can_be_made_again() {
        let c = open(false, 1, Arc::new(Fake::new(&NFT))).unwrap();
        c.execute(&[req("192.0.2.8")], &GO);
        c.execute(&[req("192.0.2.9")], &GO);
        assert!(c.is_blocked("192.0.2.9") && !c.is_blocked("192.0.2.8"));
    }

    #[test]
    fn a_failed_block_is_owed_until_it_works() {
        let (c, fake) = core();
        fake.broken.store(true, Ordering::SeqCst);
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
    fn a_batch_is_one_transaction() {
        let (c, fake) = core();
        c.execute(&[req("192.0.2.9"), req("2001:db8::9")], &GO);
        assert!(c.is_blocked("192.0.2.9") && c.is_blocked("2001:db8::9"));
        let last = fake.calls().pop().unwrap();
        assert!(last.contains("ban4 { 192.0.2.9 timeout 60s"), "{last}");
        assert!(last.contains("ban6 { 2001:db8::9 timeout 60s"), "{last}");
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
        struct Slow(Fake);
        impl Runner for Slow {
            fn feed(&self, cmd: &[String], s: &str, t: Duration) -> std::io::Result<Output> {
                std::thread::sleep(Duration::from_millis(20));
                self.0.feed(cmd, s, t)
            }
        }
        let fake = Fake::new(&[("conntrack", 0, ""), NFT[0], NFT[1]]);
        let b = Blocker::start(open(true, 100, Arc::new(Slow(fake))).unwrap());
        for i in 0..200 {
            b.block(req(&format!("198.51.100.{i}")));
        }
        let begin = Instant::now();
        b.stop(Duration::from_millis(100));
        assert!(begin.elapsed() < Duration::from_millis(500));
        assert!(count(&b.core.failed) > 100);
        assert_eq!(count(&b.core.failed) + count(&b.core.refused), 200);
    }

    #[test]
    fn queue_skips_what_is_already_blocked() {
        let (c, fake) = core();
        let b = Blocker::start(c);
        b.block(req("192.0.2.9"));
        assert!(b.flush(Duration::from_secs(2)));
        let before = fake.calls().len();
        b.block(req("192.0.2.9"));
        b.stop(Duration::from_secs(2));
        assert_eq!((fake.calls().len(), fake.bans("192.0.2.9")), (before, 1));
    }
}

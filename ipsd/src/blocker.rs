//! The response side: block requests go on a queue to one blocker thread,
//! so a slow iptables/netsh call never stalls inspection. A port of
//! `post_detection.block_ip` / `_execute_block`, with the same log lines:
//!
//! * conntrack confirms the source (Linux, `IPS_CONNTRACK_CHECK`) before
//!   anything is installed -- an ACK flag is evidence, a tracked flow past
//!   the handshake is proof;
//! * the ipset backend creates its set and DROP rule once per family;
//! * an existing rule is recognised and not duplicated;
//! * a BLOCK line carries detection time plus firewall time.

use crate::firewall::{self, Backend, Runner};
use crate::logger::{Fields, Logger};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const FIREWALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded, like `post_detection._block_queue`: a spray of spoofed sources
/// used to grow the queue without limit, each request a serial conntrack run
/// with real blocks waiting behind it. Overflow is dropped and counted.
pub const QUEUE_MAX: usize = 1024;
/// How long a source that failed conntrack confirmation is not re-queued.
const UNCONFIRMED_TTL: Duration = Duration::from_secs(30);

pub struct Request {
    pub ip: String,
    pub attack: String,
    pub port: u16,
    pub response_time: f64,
    /// Source port of the matching packet: with `port`, the exact flow
    /// conntrack must confirm.
    pub src_port: Option<u16>,
}

pub struct Core {
    pub backend: Backend,
    pub conntrack_check: String,
    pub block_timeout: i64,
    pub block_max: i64,
    runner: Arc<dyn Runner>,
    logger: Arc<Logger>,
    /// Address -> when our record of the block lapses (ipset entries time
    /// out in the kernel; iptables and netsh rules do not).
    blocked: Mutex<HashMap<String, Option<Instant>>>,
    ipset_ready: Mutex<HashSet<&'static str>>,
    conntrack_warned: AtomicBool,
    /// Sources that just failed confirmation, and when that lapses.
    unconfirmed: Mutex<HashMap<String, Instant>>,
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
            blocked: Mutex::new(HashMap::new()),
            ipset_ready: Mutex::new(HashSet::new()),
            conntrack_warned: AtomicBool::new(false),
            unconfirmed: Mutex::new(HashMap::new()),
        }
    }

    pub fn recently_unconfirmed(&self, ip: &str) -> bool {
        let mut u = self.unconfirmed.lock().unwrap_or_else(|e| e.into_inner());
        match u.get(ip) {
            Some(until) if *until > Instant::now() => true,
            Some(_) => {
                u.remove(ip);
                false
            }
            None => false,
        }
    }

    fn note_unconfirmed(&self, ip: &str) {
        let mut u = self.unconfirmed.lock().unwrap_or_else(|e| e.into_inner());
        if u.len() > 4096 {
            u.clear();
        }
        u.insert(ip.to_string(), Instant::now() + UNCONFIRMED_TTL);
    }

    pub fn is_blocked(&self, ip: &str) -> bool {
        let mut b = self.blocked.lock().unwrap_or_else(|e| e.into_inner());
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
        let until = (self.backend == Backend::Ipset)
            .then(|| Instant::now() + Duration::from_secs(self.block_timeout.max(0) as u64));
        self.blocked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(ip.to_string(), until);
    }

    /// Blocks this process installed that have not lapsed.
    pub fn blocked_now(&self) -> usize {
        let now = Instant::now();
        let b = self.blocked.lock().unwrap_or_else(|e| e.into_inner());
        b.values().filter(|u| u.map_or(true, |t| t > now)).count()
    }

    pub fn forget(&self, ip: &str) {
        self.blocked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(ip);
    }

    fn err(&self, ip: &str, msg: &str) {
        self.logger.event(
            "ERROR",
            msg,
            Fields {
                src_ip: Some(ip),
                ..Default::default()
            },
        );
    }

    /// conntrack's verdict: Some(true) a flow past the handshake, Some(false)
    /// none, None it could not be asked.
    fn handshake_completed(
        &self,
        ip: &str,
        sport: Option<u16>,
        dport: Option<u16>,
    ) -> Option<bool> {
        let out = self
            .runner
            .run(
                &firewall::conntrack_command(ip, sport, dport),
                FIREWALL_TIMEOUT,
            )
            .ok()?;
        if out.code != 0 {
            return None;
        }
        Some(firewall::handshake_in(&out.stdout))
    }

    fn confirm_source(&self, ip: &str, sport: Option<u16>, dport: Option<u16>) -> bool {
        if self.backend == Backend::Netsh || self.conntrack_check == "off" {
            return true;
        }
        match self.handshake_completed(ip, sport, dport) {
            Some(true) => true,
            Some(false) => {
                self.note_unconfirmed(ip);
                self.logger.event(
                    "INFO",
                    &format!(
                        "Not blocking {ip}: conntrack has no completed TCP connection for the matching flow (possible spoofed source)"
                    ),
                    Fields { src_ip: Some(ip), ..Default::default() },
                );
                false
            }
            None if self.conntrack_check == "on" => {
                self.err(
                    ip,
                    &format!(
                        "Not blocking {ip}: IPS_CONNTRACK_CHECK=on and conntrack could not be queried \
                         (install the conntrack package, run as root)"
                    ),
                );
                false
            }
            None => {
                if !self.conntrack_warned.swap(true, Ordering::SeqCst) {
                    self.logger.event(
                        "WARNING",
                        "conntrack unavailable; blocking on the packet-level ACK check alone. \
                         Install the conntrack package to confirm sources.",
                        Fields::default(),
                    );
                }
                true
            }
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
                .run(cmd, FIREWALL_TIMEOUT)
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

    /// The blocker thread's work for one request. Public for tests.
    pub fn execute(&self, r: &Request) {
        let ip = r.ip.as_str();
        if !self.confirm_source(ip, r.src_port, Some(r.port)) {
            return;
        }
        if self.backend == Backend::Ipset && !self.ensure_ipset(ip) {
            self.err(
                ip,
                &format!(
                    "Failed to set up ipset {}; cannot block {ip}",
                    firewall::set_name(ip)
                ),
            );
            return;
        }
        let exists = self
            .runner
            .run(&firewall::check_command(self.backend, ip), FIREWALL_TIMEOUT)
            .map(|o| o.code == 0)
            .unwrap_or(false);
        if exists {
            self.mark_blocked(ip);
            self.logger.event(
                "INFO",
                &format!("IP {ip} already blocked at firewall; skipping duplicate rule"),
                Fields {
                    src_ip: Some(ip),
                    ..Default::default()
                },
            );
            return;
        }
        let start = Instant::now();
        match self
            .runner
            .run(&firewall::block_command(self.backend, ip), FIREWALL_TIMEOUT)
        {
            Ok(o) if o.code == 0 => {
                let total = r.response_time + start.elapsed().as_secs_f64();
                self.logger.event(
                    "BLOCK",
                    &format!("Blocked IP: {ip}"),
                    Fields {
                        src_ip: Some(ip),
                        attack: Some(&r.attack),
                        port: Some(r.port),
                        response_time: Some(total),
                    },
                );
                self.mark_blocked(ip);
            }
            Ok(_) => self.err(ip, &format!("Failed to block IP: {ip}")),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                self.err(ip, &format!("Timeout blocking IP {ip}"))
            }
            Err(e) => self.err(ip, &format!("Error blocking IP {ip}: {e}")),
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
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Blocker {
    pub fn start(core: Core) -> Blocker {
        Self::start_bounded(core, QUEUE_MAX)
    }

    pub fn start_bounded(core: Core, capacity: usize) -> Blocker {
        let core = Arc::new(core);
        let (tx, rx): (SyncSender<Request>, Receiver<Request>) = sync_channel(capacity);
        let pending = Arc::new(AtomicUsize::new(0));
        let (c, p) = (core.clone(), pending.clone());
        let thread = std::thread::Builder::new()
            .name("ips-blocker".into())
            .spawn(move || {
                for req in rx {
                    #[cfg(feature = "fault")]
                    if req.attack == "KILL-BLOCKER" {
                        return;
                    }
                    c.execute(&req);
                    p.fetch_sub(1, Ordering::SeqCst);
                }
            })
            .expect("spawn blocker thread");
        Blocker {
            core,
            tx: Mutex::new(Some(tx)),
            pending,
            dropped: AtomicUsize::new(0),
            thread: Mutex::new(Some(thread)),
        }
    }

    /// Enqueue a block; returns at once. Already blocked: nothing to do.
    pub fn block(
        &self,
        ip: &str,
        attack: &str,
        port: u16,
        response_time: f64,
        src_port: Option<u16>,
    ) {
        if self.core.is_blocked(ip) || self.core.recently_unconfirmed(ip) {
            return;
        }
        if let Some(tx) = self.tx.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            self.pending.fetch_add(1, Ordering::SeqCst);
            let req = Request {
                ip: ip.to_string(),
                attack: attack.to_string(),
                port,
                response_time,
                src_port,
            };
            match tx.try_send(req) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    self.pending.fetch_sub(1, Ordering::SeqCst);
                    let n = self.dropped.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 || n % 1000 == 0 {
                        self.core.logger.event(
                            "WARNING",
                            &format!("Block queue full; dropped {n} block request(s) so far"),
                            Fields {
                                src_ip: Some(ip),
                                ..Default::default()
                            },
                        );
                    }
                }
                Err(TrySendError::Disconnected(_)) => {
                    self.pending.fetch_sub(1, Ordering::SeqCst);
                }
            }
        }
    }

    /// False once the blocker thread has died. After `stop` it is not asked.
    pub fn alive(&self) -> bool {
        self.thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|t| !t.is_finished())
    }

    /// Wait for queued blocks, up to `timeout`. False if they did not finish.
    pub fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while self.pending.load(Ordering::SeqCst) > 0 {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    }

    pub fn stop(&self, timeout: Duration) {
        self.flush(timeout);
        self.tx.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(t) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = t.join();
        }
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
        fn run(&self, cmd: &[String], _t: Duration) -> std::io::Result<Output> {
            let line = cmd.join(" ");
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

    fn req(ip: &str) -> Request {
        Request {
            ip: ip.into(),
            attack: "SQL Injection".into(),
            port: 80,
            response_time: 0.001,
            src_port: Some(40000),
        }
    }

    #[test]
    fn conntrack_is_asked_about_the_matching_flow() {
        let fake = Arc::new(Fake {
            calls: Mutex::new(vec![]),
            answers: vec![("conntrack", 0, "")],
        });
        let c = Core::new(
            Backend::Iptables,
            "auto",
            60,
            100,
            fake.clone(),
            Arc::new(Logger::new(None, false)),
        );
        c.execute(&req("192.0.2.9"));
        let calls = fake.calls.lock().unwrap().clone();
        assert_eq!(
            calls[0],
            "conntrack -L -p tcp -s 192.0.2.9 --sport 40000 --dport 80"
        );
        // Failed confirmation: not re-queued at once.
        assert!(c.recently_unconfirmed("192.0.2.9"));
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
            b.block(
                &format!("198.51.{}.{}", i / 250, i % 250),
                "x",
                80,
                0.0,
                None,
            );
        }
        assert!(b.dropped.load(Ordering::SeqCst) >= 1);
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
        c.execute(&req("192.0.2.9"));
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
        c.execute(&req("192.0.2.9"));
        assert!(!c.is_blocked("192.0.2.9"));
        assert_eq!(f.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn conntrack_missing_auto_blocks_on_but_refuses() {
        let (c, _) = core(
            Backend::Iptables,
            "auto",
            vec![("iptables -C", 1, ""), ("iptables -I", 0, "")],
        );
        c.execute(&req("192.0.2.9"));
        assert!(c.is_blocked("192.0.2.9"));
        let (c, f) = core(Backend::Iptables, "on", vec![("iptables", 0, "")]);
        c.execute(&req("192.0.2.9"));
        assert!(!c.is_blocked("192.0.2.9"));
        assert!(f
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.starts_with("iptables")));
    }

    #[test]
    fn existing_rule_is_not_duplicated() {
        let (c, f) = core(Backend::Iptables, "off", vec![("iptables -C", 0, "")]);
        c.execute(&req("192.0.2.9"));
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
        c.execute(&req("192.0.2.9"));
        c.execute(&req("192.0.2.10"));
        c.execute(&req("2001:db8::9"));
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
        b.block("192.0.2.9", "x", 80, 0.0, None);
        assert!(b.flush(Duration::from_secs(2)));
        b.block("192.0.2.9", "x", 80, 0.0, None);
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

//! The SIEM socket: line-delimited JSON to the collector
//! (SOC_INGEST_HOST:SOC_INGEST_PORT, default 127.0.0.1:5140), the same
//! `hello` and `ips_detection` messages the Python sensor sends.
//!
//! Best effort by construction: `emit` puts the message on a bounded queue
//! and returns; a full queue drops the detection for the SIEM (counted,
//! logged once) and never stalls inspection. ips_events.log still has it.
//!
//! A collector that is not there is tried again, at most once every RETRY;
//! detections emitted in the meantime are dropped and counted. When a
//! connection ends, a new one is tried at least SPACING after the old one
//! began, and the detections wait in the queue for that one try. A collector
//! that hangs up again and again so gets one connection a second.
//!
//! KNOWN DIFFERENCE: the Python sensor falls back to the in-process soc_core
//! hook while it has never reached a collector. ipsd has no such hook.

use crate::logger::{Fields, Logger};
use serde_json::{json, Value};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const QUEUE_MAX: usize = 1000;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
const RETRY: Duration = Duration::from_secs(5);
/// Shortest time between two connections. Not longer: a detection carries no
/// time of its own, and the collector dates it when it arrives.
const SPACING: Duration = Duration::from_secs(1);
/// How long a new connection is watched for an immediate close: a collector
/// with no free slot accepts and then closes.
const SETTLE: Duration = Duration::from_millis(50);

pub struct Siem {
    tx: Mutex<Option<SyncSender<Value>>>,
    /// Not delivered: the queue was full, or the collector not there.
    pub dropped: Arc<AtomicU64>,
    /// Written to the socket. The collector does not say what it read.
    pub sent: Arc<AtomicU64>,
    emitted: AtomicU64,
    /// Set when `stop` gave up on the emitter and counted what was left. The
    /// emitter counts under this lock, so nothing is counted twice.
    settled: Arc<Mutex<bool>>,
    drop_warned: AtomicBool,
    logger: Arc<Logger>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

struct Client {
    host: String,
    port: u16,
    /// The last answer. Once the capture is locked down (lockdown.rs) DNS
    /// may not work any more, so a name is looked up before that.
    addrs: Vec<SocketAddr>,
    sock: Option<TcpStream>,
    next_try: Instant,
    /// The last connection ended and no new one was tried yet.
    hung_up: bool,
    connected: Instant,
}

/// Whether the collector still holds its end open, waiting up to `wait` for a
/// close. A write to a connection that the other side has closed succeeds once
/// and the detection is gone, so this is asked before writing. What is written
/// before the close arrives is still lost, and after a wait that can be the
/// whole queue; only an answer from the collector could tell, and it sends
/// none. Anything it does send is discarded.
fn is_open(s: &mut TcpStream, wait: Duration) -> bool {
    if s.set_nonblocking(true).is_err() {
        return false;
    }
    let deadline = Instant::now() + wait;
    for _ in 0..64 {
        match s.read(&mut [0; 4096]) {
            Ok(0) => return false,
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return false,
        }
    }
    s.set_nonblocking(false).is_ok()
}

impl Client {
    fn connect(&mut self) -> bool {
        let now = Instant::now();
        if now < self.next_try {
            if !self.hung_up {
                return false;
            }
            std::thread::sleep(self.next_try - now);
        }
        self.hung_up = false;
        self.next_try = Instant::now() + RETRY;
        if let Ok(a) = (self.host.as_str(), self.port).to_socket_addrs() {
            self.addrs = a.collect();
        }
        for addr in &self.addrs {
            if let Ok(mut s) = TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
                let _ = s.set_nodelay(true);
                let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
                let hello = json!({"kind": "hello", "protocol": 1, "sensor": "ips"});
                if s.write_all(format!("{hello}\n").as_bytes()).is_ok() && is_open(&mut s, SETTLE) {
                    self.sock = Some(s);
                    self.connected = Instant::now();
                    return true;
                }
            }
        }
        false
    }

    fn send(&mut self, line: &[u8]) -> bool {
        for _ in 0..2 {
            if self.sock.is_none() && !self.connect() {
                return false;
            }
            if let Some(s) = self.sock.as_mut() {
                if is_open(s, Duration::ZERO) && s.write_all(line).is_ok() {
                    return true;
                }
            }
            self.sock = None;
            self.hung_up = true;
            self.next_try = self.connected + SPACING;
        }
        false
    }
}

/// The collector's addresses, looked up before the lockdown.
pub fn resolve(enabled: bool, host: &str, port: &str) -> Vec<SocketAddr> {
    match port.trim().parse::<u16>() {
        Ok(p) if enabled => (host, p)
            .to_socket_addrs()
            .map(Iterator::collect)
            .unwrap_or_default(),
        _ => vec![],
    }
}

impl Siem {
    /// None when IPS_SIEM_EMIT=0: nothing is started, nothing is sent.
    pub fn start(
        enabled: bool,
        host: &str,
        port: &str,
        addrs: Vec<SocketAddr>,
        logger: Arc<Logger>,
    ) -> Option<Siem> {
        if !enabled {
            return None;
        }
        let port: u16 = port.trim().parse().ok()?;
        let (tx, rx): (SyncSender<Value>, Receiver<Value>) = sync_channel(QUEUE_MAX);
        let sent = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(0));
        let settled = Arc::new(Mutex::new(false));
        let (s2, d2, settled2) = (sent.clone(), dropped.clone(), settled.clone());
        let mut client = Client {
            host: host.to_string(),
            port,
            addrs,
            sock: None,
            next_try: Instant::now(),
            hung_up: false,
            connected: Instant::now(),
        };
        let thread = std::thread::Builder::new()
            .name("ips-siem-emit".into())
            .spawn(move || {
                for msg in rx {
                    #[cfg(feature = "fault")]
                    if msg["payload"] == "KILL-SIEM" {
                        return;
                    }
                    let line = format!("{msg}\n");
                    let count = if client.send(line.as_bytes()) {
                        &s2
                    } else {
                        &d2
                    };
                    let settled = settled2.lock().unwrap_or_else(|e| e.into_inner());
                    if *settled {
                        return;
                    }
                    count.fetch_add(1, Ordering::Relaxed);
                }
            })
            .ok()?;
        Some(Siem {
            tx: Mutex::new(Some(tx)),
            dropped,
            sent,
            emitted: AtomicU64::new(0),
            settled,
            drop_warned: AtomicBool::new(false),
            logger,
            thread: Mutex::new(Some(thread)),
        })
    }

    pub fn emit(&self, message: Value) {
        let guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        self.emitted.fetch_add(1, Ordering::Relaxed);
        let Some(tx) = guard.as_ref() else {
            // An inspection worker that outlived `stop`.
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if let Err(TrySendError::Full(_)) = tx.try_send(message) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            if !self.drop_warned.swap(true, Ordering::Relaxed) {
                // Not println!: it panics when stdout is gone, and this is
                // the inspection thread.
                self.logger.event(
                    "WARNING",
                    &format!(
                        "SIEM queue is full at {QUEUE_MAX}; detections are not sent until the \
                         collector catches up. This file still has them."
                    ),
                    Fields::default(),
                );
            }
        }
    }

    /// False once the emitter has died. After `stop` it is not asked.
    pub fn alive(&self) -> bool {
        self.thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|t| !t.is_finished())
    }

    /// Close the queue and let the emitter deliver what is left.
    pub fn stop(&self, timeout: Duration) {
        self.tx.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(t) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let deadline = Instant::now() + timeout;
            while !t.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            if t.is_finished() {
                let _ = t.join();
            }
            // It hangs on a collector that does not read, or it died. The one
            // being written now counts as dropped, whatever becomes of it.
            let _tx = self.tx.lock().unwrap_or_else(|e| e.into_inner());
            let mut settled = self.settled.lock().unwrap_or_else(|e| e.into_inner());
            *settled = true;
            let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
            let left = n(&self.emitted).saturating_sub(n(&self.sent) + n(&self.dropped));
            self.dropped.fetch_add(left, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    fn quiet() -> Arc<Logger> {
        Arc::new(Logger::new(None, false))
    }

    #[test]
    fn sends_hello_then_messages() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let siem = Siem::start(true, "127.0.0.1", &port, vec![], quiet()).unwrap();
        siem.emit(json!({"kind": "ips_detection", "src_ip": "192.0.2.9"}));
        let (conn, _) = listener.accept().unwrap();
        let mut lines = BufReader::new(conn).lines();
        let hello: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        assert_eq!(hello["kind"], "hello");
        let det: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        assert_eq!(det["src_ip"], "192.0.2.9");
        siem.stop(Duration::from_secs(1));
    }

    /// A collector that reads `lines` from each connection, and hangs up
    /// `later` than that.
    fn hangs_up_after(lines: usize, later: Duration) -> (String, std::sync::mpsc::Receiver<Value>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let conn = conn.unwrap();
                for line in BufReader::new(&conn).lines().take(lines) {
                    let _ = tx.send(serde_json::from_str(&line.unwrap()).unwrap());
                }
                std::thread::sleep(later);
                drop(conn);
                let _ = tx.send(json!("closed"));
            }
        });
        (port, rx)
    }

    #[test]
    fn a_close_before_the_next_detection_costs_nothing() {
        let (port, rx) = hangs_up_after(2, Duration::ZERO);
        let siem = Siem::start(true, "127.0.0.1", &port, vec![], quiet()).unwrap();
        for n in 0..3 {
            siem.emit(json!({ "n": n }));
            let next = || rx.recv_timeout(Duration::from_secs(5)).expect("lost");
            assert_eq!(next()["kind"], "hello");
            assert_eq!(next()["n"], n);
            assert_eq!(next(), "closed");
        }
        siem.stop(Duration::from_secs(1));
        assert_eq!(siem.sent.load(Ordering::Relaxed), 3);
        assert_eq!(siem.dropped.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_collector_that_keeps_hanging_up_gets_one_connection_a_second() {
        let (port, rx) = hangs_up_after(1, SETTLE * 3);
        let siem = Siem::start(true, "127.0.0.1", &port, vec![], quiet()).unwrap();
        for n in 0..100 {
            siem.emit(json!({ "n": n }));
            std::thread::sleep(Duration::from_millis(15));
        }
        siem.stop(Duration::from_secs(2));
        let connections = rx.try_iter().filter(|m| *m == "closed").count();
        assert!((2..=4).contains(&connections), "{connections} connections");
        let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
        assert_eq!(n(&siem.sent) + n(&siem.dropped), 100);
    }

    #[test]
    fn nothing_is_counted_twice_when_stop_gives_up() {
        let (port, _rx) = hangs_up_after(1, Duration::from_millis(100));
        let siem = Siem::start(true, "127.0.0.1", &port, vec![], quiet()).unwrap();
        siem.emit(json!({ "n": 0 }));
        std::thread::sleep(Duration::from_millis(400));
        for n in 1..500 {
            siem.emit(json!({ "n": n })); // they wait for the next connection
        }
        siem.stop(Duration::from_millis(50));
        siem.emit(json!({"n": "late"}));
        let total = || siem.sent.load(Ordering::Relaxed) + siem.dropped.load(Ordering::Relaxed);
        assert_eq!(total(), 501);
        std::thread::sleep(Duration::from_millis(1200)); // the emitter wakes up
        assert_eq!(total(), 501);
    }

    #[test]
    fn a_collector_that_accepts_and_closes_counts_as_dropped() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                drop(conn);
            }
        });
        let siem = Siem::start(true, "127.0.0.1", &port, vec![], quiet()).unwrap();
        for n in 0..50 {
            siem.emit(json!({ "n": n }));
        }
        siem.stop(Duration::from_secs(5));
        assert_eq!(siem.sent.load(Ordering::Relaxed), 0);
        assert_eq!(siem.dropped.load(Ordering::Relaxed), 50);
    }

    #[test]
    fn a_collector_that_never_reads_leaves_nothing_unexplained() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let siem = Siem::start(true, "127.0.0.1", &port, vec![], quiet()).unwrap();
        for _ in 0..QUEUE_MAX {
            siem.emit(json!({"payload": "x".repeat(20_000)}));
        }
        siem.stop(Duration::from_millis(300));
        let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
        assert_eq!(n(&siem.sent) + n(&siem.dropped), QUEUE_MAX as u64);
        assert!(n(&siem.dropped) > 0);
        drop(listener);
    }

    #[test]
    fn disabled_or_unreachable_never_blocks() {
        assert!(Siem::start(false, "127.0.0.1", "5140", vec![], quiet()).is_none());
        // Nothing listens on port 9 of loopback (discard is not running).
        let siem = Siem::start(true, "127.0.0.1", "9", vec![], quiet()).unwrap();
        let t = Instant::now();
        for i in 0..5000 {
            siem.emit(json!({"n": i}));
        }
        assert!(t.elapsed() < Duration::from_secs(1));
        siem.stop(Duration::from_secs(2));
        assert_eq!(siem.dropped.load(Ordering::Relaxed), 5000);
    }
}

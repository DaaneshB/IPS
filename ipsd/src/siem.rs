//! The SIEM socket: line-delimited JSON to the collector
//! (SOC_INGEST_HOST:SOC_INGEST_PORT, default 127.0.0.1:5140), the same
//! `hello` and `ips_detection` messages the Python sensor sends.
//!
//! Best effort by construction: `emit` puts the message on a bounded queue
//! and returns; a full queue drops the detection for the SIEM (counted,
//! logged once) and never stalls inspection. ips_events.log still has it.
//!
//! KNOWN DIFFERENCE: the Python sensor gives up on the socket for the whole
//! run if the first connection fails (then tries the in-process soc_core
//! hook). ipsd has no in-process hook, so it keeps retrying, at most once
//! every RETRY seconds; detections emitted while the collector is down are
//! dropped, not buffered.

use crate::logger::{Fields, Logger};
use serde_json::{json, Value};
use std::io::Write;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const QUEUE_MAX: usize = 1000;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
const RETRY: Duration = Duration::from_secs(5);

pub struct Siem {
    tx: Mutex<Option<SyncSender<Value>>>,
    /// Not delivered: the queue was full, or the collector not there.
    pub dropped: Arc<AtomicU64>,
    pub sent: Arc<AtomicU64>,
    emitted: AtomicU64,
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
}

impl Client {
    fn connect(&mut self) -> bool {
        if Instant::now() < self.next_try {
            return false;
        }
        self.next_try = Instant::now() + RETRY;
        if let Ok(a) = (self.host.as_str(), self.port).to_socket_addrs() {
            self.addrs = a.collect();
        }
        for addr in &self.addrs {
            if let Ok(mut s) = TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
                let _ = s.set_nodelay(true);
                let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
                let hello = json!({"kind": "hello", "protocol": 1, "sensor": "ips"});
                if s.write_all(format!("{hello}\n").as_bytes()).is_ok() {
                    self.sock = Some(s);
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
                if s.write_all(line).is_ok() {
                    return true;
                }
            }
            self.sock = None;
            self.next_try = Instant::now(); // a broken connection retries at once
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
        let (s2, d2) = (sent.clone(), dropped.clone());
        let mut client = Client {
            host: host.to_string(),
            port,
            addrs,
            sock: None,
            next_try: Instant::now(),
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
                    if client.send(line.as_bytes()) {
                        s2.fetch_add(1, Ordering::Relaxed);
                    } else {
                        d2.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
            .ok()?;
        Some(Siem {
            tx: Mutex::new(Some(tx)),
            dropped,
            sent,
            emitted: AtomicU64::new(0),
            drop_warned: AtomicBool::new(false),
            logger,
            thread: Mutex::new(Some(thread)),
        })
    }

    pub fn emit(&self, message: Value) {
        let guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tx) = guard.as_ref() else { return };
        self.emitted.fetch_add(1, Ordering::Relaxed);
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
            // It hangs on a collector that does not read, or it died.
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

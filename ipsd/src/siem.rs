//! The SIEM socket: line-delimited JSON to the collector
//! (SOC_INGEST_HOST:SOC_INGEST_PORT, default 127.0.0.1:5140), the same
//! `hello` and `ips_detection` messages the Python sensor sends.
//!
//! Best effort by construction: `emit` puts the message on a bounded queue
//! and returns; a full queue drops the detection for the SIEM (counted,
//! warned once) and never stalls inspection. ips_events.log still has it.
//!
//! KNOWN DIFFERENCE: the Python sensor gives up on the socket for the whole
//! run if the first connection fails (then tries the in-process soc_core
//! hook). ipsd has no in-process hook, so it keeps retrying, at most once
//! every RETRY seconds; detections emitted while the collector is down are
//! dropped, not buffered.

use serde_json::{json, Value};
use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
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
    pub dropped: Arc<AtomicU64>,
    pub sent: Arc<AtomicU64>,
    drop_warned: AtomicBool,
    thread: Mutex<Option<JoinHandle<()>>>,
}

struct Client {
    host: String,
    port: u16,
    sock: Option<TcpStream>,
    next_try: Instant,
}

impl Client {
    fn connect(&mut self) -> bool {
        if Instant::now() < self.next_try {
            return false;
        }
        self.next_try = Instant::now() + RETRY;
        let addrs = match (self.host.as_str(), self.port).to_socket_addrs() {
            Ok(a) => a.collect::<Vec<_>>(),
            Err(_) => return false,
        };
        for addr in addrs {
            if let Ok(mut s) = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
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

impl Siem {
    /// None when IPS_SIEM_EMIT=0: nothing is started, nothing is sent.
    pub fn start(enabled: bool, host: &str, port: &str) -> Option<Siem> {
        if !enabled {
            return None;
        }
        let port: u16 = port.trim().parse().ok()?;
        let (tx, rx): (SyncSender<Value>, Receiver<Value>) = sync_channel(QUEUE_MAX);
        let sent = Arc::new(AtomicU64::new(0));
        let s2 = sent.clone();
        let mut client = Client {
            host: host.to_string(),
            port,
            sock: None,
            next_try: Instant::now(),
        };
        let thread = std::thread::Builder::new()
            .name("ips-siem-emit".into())
            .spawn(move || {
                for msg in rx {
                    let line = format!("{msg}\n");
                    if client.send(line.as_bytes()) {
                        s2.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
            .ok()?;
        Some(Siem {
            tx: Mutex::new(Some(tx)),
            dropped: Arc::new(AtomicU64::new(0)),
            sent,
            drop_warned: AtomicBool::new(false),
            thread: Mutex::new(Some(thread)),
        })
    }

    pub fn emit(&self, message: Value) {
        let guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tx) = guard.as_ref() else { return };
        if let Err(TrySendError::Full(_)) = tx.try_send(message) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            if !self.drop_warned.swap(true, Ordering::Relaxed) {
                println!(
                    "[siem] emit queue full ({QUEUE_MAX}); dropping structured detections until the \
                     collector catches up. ips_events.log still has them."
                );
            }
        }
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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    #[test]
    fn sends_hello_then_messages() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let siem = Siem::start(true, "127.0.0.1", &port).unwrap();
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
    fn disabled_or_unreachable_never_blocks() {
        assert!(Siem::start(false, "127.0.0.1", "5140").is_none());
        // Nothing listens on port 9 of loopback (discard is not running).
        let siem = Siem::start(true, "127.0.0.1", "9").unwrap();
        let t = Instant::now();
        for i in 0..5000 {
            siem.emit(json!({"n": i}));
        }
        assert!(t.elapsed() < Duration::from_secs(1));
        siem.stop(Duration::from_secs(2));
    }
}

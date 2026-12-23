//! Live capture (feature `live`): libpcap on Linux, Npcap on Windows.
//!
//! The thread model is the Python sensor's: one capture thread extracts the
//! fields and hands them to a bounded queue; IPS_NUM_WORKERS threads match
//! and respond; when the queue is full the packet is dropped and counted,
//! reported at most once every DROP_INTERVAL. The main thread prints a
//! heartbeat and is where Ctrl+C lands.

use crate::packet::{extract, Extracted, Link};
use crate::sensor::Sensor;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const DROP_INTERVAL: Duration = Duration::from_secs(5);
/// How long a read waits before checking the stop flag.
///
/// On Linux the read timeout alone does not do this: with immediate mode on
/// (needed so a packet is inspected when it arrives, not when a buffer
/// fills), libpcap 1.10 polls with no timeout and an idle interface never
/// returns -- a stopped sensor then hung on shutdown, found by the namespace
/// test. So on Unix the handle is non-blocking and the capture thread waits
/// in poll(2) itself, for at most this long.
const READ_TIMEOUT_MS: i32 = 250;

/// The default interface: "lo" on Linux; on Windows, Npcap's loopback
/// device if it is installed. Loopback is preferred as in the Python
/// sensor: nothing there belongs to anyone else, so a block cannot cut the
/// machine off.
pub fn default_interface() -> String {
    if !cfg!(windows) {
        return "lo".into();
    }
    interfaces()
        .into_iter()
        .find(|n| n.to_lowercase().contains("npf_loopback"))
        .unwrap_or_else(|| r"\Device\NPF_Loopback".into())
}

pub fn interfaces() -> Vec<String> {
    pcap::Device::list()
        .map(|l| l.into_iter().map(|d| d.name).collect())
        .unwrap_or_default()
}

/// Whether blocking on this interface is safe from self-lockout.
pub fn is_loopback(name: &str) -> bool {
    !name.is_empty() && (name == "lo" || name.to_lowercase().contains("loopback"))
}

#[derive(Default)]
pub struct Counters {
    pub captured: AtomicU64,
    pub dropped: AtomicU64,
    drops_since_report: AtomicU64,
    last_report: Mutex<Option<Instant>>,
}

pub struct Running {
    pub counters: Arc<Counters>,
    pub stop: Arc<AtomicBool>,
    capture: Option<JoinHandle<Result<(), String>>>,
    workers: Vec<JoinHandle<()>>,
    pub queued: Arc<AtomicU64>,
}

/// Open the device and install the filter. Separate from `start` so a bad
/// interface or filter is a startup refusal, not a dead capture thread.
pub fn open(interface: &str, bpf: &str) -> Result<(pcap::Capture<pcap::Active>, Link), String> {
    let mut cap = pcap::Capture::from_device(interface)
        .map_err(|e| e.to_string())?
        .promisc(false)
        .snaplen(65535)
        .immediate_mode(true)
        .timeout(READ_TIMEOUT_MS)
        .open()
        .map_err(|e| e.to_string())?;
    if !bpf.is_empty() {
        cap.filter(bpf, true)
            .map_err(|e| format!("the capture filter was rejected: {e}"))?;
    }
    #[cfg(unix)]
    let cap = cap.setnonblock().map_err(|e| e.to_string())?;
    let dlt = cap.get_datalink().0;
    let link =
        Link::from_linktype(dlt).ok_or_else(|| format!("link type {dlt} is not supported"))?;
    Ok((cap, link))
}

pub fn start(
    mut cap: pcap::Capture<pcap::Active>,
    link: Link,
    sensor: Arc<Sensor>,
    workers: usize,
    queue_max: usize,
) -> Running {
    let (tx, rx) = sync_channel::<Extracted>(queue_max);
    let rx: Arc<Mutex<Receiver<Extracted>>> = Arc::new(Mutex::new(rx));
    let counters = Arc::new(Counters::default());
    let stop = Arc::new(AtomicBool::new(false));
    let queued = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::new();
    for i in 0..workers {
        let (rx, sensor, queued) = (rx.clone(), sensor.clone(), queued.clone());
        handles.push(
            std::thread::Builder::new()
                .name(format!("ips-worker-{i}"))
                .spawn(move || loop {
                    let item = { rx.lock().unwrap_or_else(|e| e.into_inner()).recv() };
                    match item {
                        Ok(item) => {
                            queued.fetch_sub(1, Ordering::Relaxed);
                            sensor.process(&item);
                        }
                        Err(_) => return,
                    }
                })
                .expect("spawn worker"),
        );
    }

    let (c, s, q, sensor2) = (
        counters.clone(),
        stop.clone(),
        queued.clone(),
        sensor.clone(),
    );
    let capture = std::thread::Builder::new()
        .name("ips-capture".into())
        .spawn(move || {
            while !s.load(Ordering::Relaxed) {
                let frame = match cap.next_packet() {
                    Ok(p) => p,
                    Err(pcap::Error::TimeoutExpired) => {
                        wait_readable(&cap);
                        continue;
                    }
                    Err(e) => return Err(e.to_string()),
                };
                c.captured.fetch_add(1, Ordering::Relaxed);
                let Some(item) = extract(frame.data, link) else {
                    sensor2.metrics.record(0.0);
                    continue;
                };
                q.fetch_add(1, Ordering::Relaxed);
                match tx.try_send(item) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                        q.fetch_sub(1, Ordering::Relaxed);
                        sensor2.metrics.record(0.0);
                        note_drop(&c, &sensor2);
                    }
                }
            }
            Ok(())
        })
        .expect("spawn capture");

    Running {
        counters,
        stop,
        capture: Some(capture),
        workers: handles,
        queued,
    }
}

#[cfg(unix)]
fn wait_readable(cap: &pcap::Capture<pcap::Active>) {
    use std::os::unix::io::AsRawFd;
    let mut fds = libc::pollfd {
        fd: cap.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd for the duration of the call.
    unsafe {
        libc::poll(&mut fds, 1, READ_TIMEOUT_MS);
    }
}

#[cfg(not(unix))]
fn wait_readable(_cap: &pcap::Capture<pcap::Active>) {
    // Npcap's read timeout already returned after READ_TIMEOUT_MS.
}

fn note_drop(c: &Counters, sensor: &Sensor) {
    c.dropped.fetch_add(1, Ordering::Relaxed);
    c.drops_since_report.fetch_add(1, Ordering::Relaxed);
    let mut last = c.last_report.lock().unwrap_or_else(|e| e.into_inner());
    if last.is_some_and(|t| t.elapsed() < DROP_INTERVAL) {
        return;
    }
    *last = Some(Instant::now());
    let count = c.drops_since_report.swap(0, Ordering::Relaxed);
    let total = c.dropped.load(Ordering::Relaxed);
    sensor.logger.event(
        "WARNING",
        &format!(
            "Packet queue full -- dropped {count} packet(s) in the last {}s ({total} total); the sensor is \
             inspecting less traffic than is arriving",
            DROP_INTERVAL.as_secs()
        ),
        Default::default(),
    );
}

impl Running {
    /// Some(error) once the capture thread has died; None while it runs.
    pub fn failure(&mut self) -> Option<String> {
        if self.capture.as_ref().is_some_and(|h| h.is_finished()) {
            let h = self.capture.take().expect("checked");
            return match h.join() {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e),
                Err(_) => Some("capture thread panicked".into()),
            };
        }
        None
    }

    pub fn alive(&self) -> bool {
        self.capture.is_some()
    }

    /// Stop capturing, let the workers drain the queue, join everything.
    pub fn shutdown(mut self, timeout: Duration) -> Option<String> {
        self.stop.store(true, Ordering::Relaxed);
        let mut failure = None;
        if let Some(h) = self.capture.take() {
            if let Ok(Err(e)) = h.join() {
                failure = Some(e);
            }
        }
        // The capture thread owned the sender; it is gone, so the workers
        // finish the queue and see the channel close.
        let deadline = Instant::now() + timeout;
        for w in self.workers.drain(..) {
            while !w.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            if w.is_finished() {
                let _ = w.join();
            }
        }
        failure
    }
}

//! Live capture (feature `live`): libpcap on Linux, Npcap on Windows.
//!
//! The thread model is the Python sensor's: one capture thread extracts the
//! fields and hands them to bounded queues; IPS_NUM_WORKERS threads match
//! and respond; when a queue is full the packet is dropped and counted. The
//! main thread reports the counters, checks that every thread is alive
//! ([`Running::failure`]) and is where Ctrl+C lands.

use crate::flows::{Caps, Handshakes, Opening, CAPS};
use crate::inspect::Inspector;
use crate::origin::Origin;
use crate::packet::{parse, Link, Packet, Skip, Tcp};
use crate::sensor::Sensor;
use crate::stats::{add, Stats};
use std::mem::ManuallyDrop;
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, TrySendError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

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

/// Payload bytes waiting across all queues. The packet count alone bounds
/// nothing: 10,000 GRO-merged frames are 600 MB on a 1 GB VPS.
pub const QUEUE_BYTES: usize = 32 << 20;

/// A packet on its way to its worker.
struct Job {
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
    blockable: bool,
    tcp: Option<Tcp>,
    opening: Option<Opening>,
    payload: Box<[u8]>,
}

impl Job {
    fn packet(&self) -> Packet<'_> {
        Packet {
            src: self.src,
            dst: self.dst,
            src_port: self.src_port,
            dst_port: self.dst_port,
            blockable: self.blockable,
            tcp: self.tcp,
            payload: &self.payload,
        }
    }
}

pub struct Running {
    pub stop: Arc<AtomicBool>,
    capture: Option<JoinHandle<Result<(), String>>>,
    workers: Vec<JoinHandle<()>>,
    sensor: Arc<Sensor>,
}

/// An open capture, and whether it sees everything `open` asked for.
pub struct Opened {
    pub cap: pcap::Capture<pcap::Active>,
    pub link: Link,
    /// Which SYN-ACKs seen here are this host's.
    pub origin: Origin,
    /// What the filter leaves out because this link would not take it.
    pub narrow: Option<String>,
}

/// The configured filter names destination ports, and three kinds of packet
/// for those ports slip past it: later IP fragments (no port in them), IP
/// packets with an extension or authentication header, and VLAN-tagged
/// frames. The parser sorts them out and counts what it cannot inspect.
/// Not among them either: the host's own SYN-ACKs, which prove a client
/// (`flows::Handshakes`). By flags alone, because naming every port again
/// makes a long filter; those to the host's own connections are harmless.
/// Widest first; not every kind of link knows VLAN tags.
pub fn wide_filters(bpf: &str) -> [String; 2] {
    each_tag(&format!("({})", wide(bpf)))
}

/// The same without the SYN-ACKs that arrive. A neighbour can write one in
/// this host's name, but only the kernel says which way a frame went. For
/// Ethernet: a frame under 48 bytes has no TCP flags to read, and reading them
/// would refuse it. Not `len >= 48`: libpcap 1.10 then gets the offsets behind
/// a second VLAN tag wrong.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn wide_filters_own(bpf: &str) -> [String; 2] {
    each_tag(&format!(
        "(({}) and not (inbound and greater 48 and {SYN_ACK}))",
        wide(bpf)
    ))
}

const SYN_ACK: &str = "(tcp[13] & 0x12 = 0x12 or (ip6[6] = 6 and ip6[53] & 0x12 = 0x12))";

fn wide(bpf: &str) -> String {
    format!(
        "({bpf}) or {SYN_ACK} or (ip[6:2] & 0x1fff != 0) or (ip[9] = 51) or \
         (ip6 and (ip6[6] = 0 or ip6[6] = 43 or ip6[6] = 44 or ip6[6] = 51 or ip6[6] = 60))"
    )
}

fn each_tag(one: &str) -> [String; 2] {
    // Last, and nested for a second tag: each `vlan` moves the offsets of
    // everything after it.
    let tagged = format!("{one} or (vlan and ({one} or (vlan and {one})))");
    [tagged, one.into()]
}

pub const NO_PROOF: &str =
    "Handshakes cannot be seen for certain on this link: a block needs conntrack's word, \
     and a source that resets its connections is only logged";

const MAX_TAGGED_PORTS: usize = 100;

/// Hold the low descriptor numbers, so that the capture gets a high one. The
/// firewall tools inherit the filter in lockdown.rs, which goes by number,
/// and their own sockets take the lowest numbers.
#[cfg(target_os = "linux")]
fn hold_low_descriptors() -> Result<Vec<std::fs::File>, String> {
    use std::os::fd::AsRawFd;
    let mut held = Vec::new();
    loop {
        let f = std::fs::File::open("/dev/null")
            .map_err(|e| format!("ipsd needs a limit of 256 open files (ulimit -n): {e}"))?;
        let last = f.as_raw_fd() >= 100;
        held.push(f);
        if last {
            return Ok(held);
        }
    }
}

/// Open the device and install the filter. Separate from `start` so a bad
/// interface or filter is a startup refusal, not a dead capture thread.
pub fn open(interface: &str, bpf: &str) -> Result<Opened, String> {
    #[cfg(target_os = "linux")]
    let _held = hold_low_descriptors()?;
    let mut cap = pcap::Capture::from_device(interface)
        .map_err(|e| e.to_string())?
        .promisc(false)
        .snaplen(262_144) // GRO/TSO: 65535 of IP plus the link header
        // The kernel gives every packet a slot of the snap length, so this
        // is about 1,000 packets, not 64 MB of traffic. In kernel memory it
        // takes about twice that, outside the process's own limit.
        .buffer_size(64 << 20)
        .immediate_mode(true)
        .timeout(READ_TIMEOUT_MS)
        .open()
        .map_err(|e| e.to_string())?;
    let (mut narrow, mut origin) = (None, Origin::Unknown);
    if !bpf.is_empty() {
        let ports = bpf.matches("port").count();
        let mut last = String::new();
        let mut set = None;
        for (i, filter) in wide_filters(bpf).into_iter().enumerate() {
            // It names every port three times, and compiling it takes seconds
            // from about 300 on. Only a very long IPS_EXTRA_PORTS gets there.
            if i == 0 && ports > MAX_TAGGED_PORTS {
                last = "too many ports for that filter".into();
                continue;
            }
            match cap.filter(&filter, true) {
                Ok(()) => {
                    narrow = (i > 0).then(|| format!("VLAN-tagged frames are not seen ({last})"));
                    set = Some(i);
                    break;
                }
                Err(e) => last = e.to_string(),
            }
        }
        match set {
            Some(_) if interface == "lo" => origin = Origin::Loopback,
            #[cfg(target_os = "linux")]
            Some(i) if cap.get_datalink().0 == 1 => {
                if let Some(since) = crate::origin::attach(&cap, &wide_filters_own(bpf)[i]) {
                    origin = Origin::leaving(interface, since);
                }
            }
            Some(_) => {}
            None => {
                narrow = Some(format!(
                    "VLAN-tagged frames, later fragments and IPv6 extension headers are not seen ({last})"
                ));
                cap.filter(bpf, true)
                    .map_err(|e| format!("the capture filter was rejected: {e}"))?;
            }
        }
    }
    #[cfg(unix)]
    let cap = cap.setnonblock().map_err(|e| e.to_string())?;
    let dlt = cap.get_datalink().0;
    let link =
        Link::from_linktype(dlt).ok_or_else(|| format!("link type {dlt} is not supported"))?;
    Ok(Opened {
        cap,
        link,
        origin,
        narrow,
    })
}

pub fn start(opened: Opened, sensor: Arc<Sensor>, workers: usize, queue_max: usize) -> Running {
    // Never closed, not even if its thread panics: the receive-only filter
    // (lockdown.rs) goes by descriptor number, and the next file opened would
    // get this number and be refused every write. The process is about to end.
    let Opened {
        cap,
        link,
        mut origin,
        ..
    } = opened;
    let mut cap = ManuallyDrop::new(cap);
    let stop = Arc::new(AtomicBool::new(false));
    let queued_bytes = Arc::new(AtomicUsize::new(0));

    // One queue per worker, picked by flow: a flow's packets are inspected
    // in order, and workers share no lock.
    let mut txs = Vec::new();
    let mut handles = Vec::new();
    let caps = Caps {
        flows: CAPS.flows.div_ceil(workers),
        bytes: CAPS.bytes / workers,
        idle: CAPS.idle,
    };
    for i in 0..workers {
        let (tx, rx) = sync_channel::<Job>(queue_max.div_ceil(workers));
        txs.push(tx);
        let (sensor, bytes) = (sensor.clone(), queued_bytes.clone());
        handles.push(
            std::thread::Builder::new()
                .name(format!("ips-worker-{i}"))
                .spawn(move || worker(&sensor, rx, &bytes, caps))
                .expect("spawn worker"),
        );
    }

    let (s, q, held) = (stop.clone(), queued_bytes, sensor.clone());
    let capture = std::thread::Builder::new()
        .name("ips-capture".into())
        .spawn(move || {
            let m = &sensor.stats;
            let mut next_stats = Instant::now();
            let mut handshakes = Handshakes::default();
            while !s.load(Ordering::Relaxed) {
                if Instant::now() >= next_stats {
                    next_stats = Instant::now() + Duration::from_secs(1);
                    note_kernel(&mut cap, m);
                    if !origin.refresh() {
                        sensor.unsure.store(true, Ordering::Relaxed);
                        handshakes = Handshakes::default();
                        sensor.logger.info(NO_PROOF);
                    }
                }
                let frame = match cap.next_packet() {
                    Ok(p) => p,
                    Err(pcap::Error::TimeoutExpired) => {
                        wait_readable(&cap);
                        continue;
                    }
                    Err(e) => return Err(e.to_string()),
                };
                add(&m.captured);
                #[cfg(feature = "fault")]
                if frame.data.ends_with(b"KILL-CAPTURE") {
                    panic!("injected fault");
                }
                // A frame that finds a bug in the parser costs that frame.
                let p = match catch_unwind(AssertUnwindSafe(|| parse(frame.data, link))) {
                    Ok(Ok(p)) => p,
                    Ok(Err(why)) => {
                        m.skip(why);
                        continue;
                    }
                    Err(_) => {
                        add(&m.panics);
                        continue;
                    }
                };
                let ts = frame.header.ts;
                let at = Duration::from_secs(ts.tv_sec as u64)
                    + Duration::from_micros(ts.tv_usec as u64);
                let ours = p.tcp.is_some_and(|t| t.syn_ack) && origin.wrote(&p, at);
                let opening = handshakes.note(&p, ours);
                if p.payload.is_empty() && opening.is_none() {
                    m.skip(Skip::Empty);
                    continue;
                }
                let n = p.payload.len();
                if q.load(Ordering::Relaxed) + n > QUEUE_BYTES {
                    add(&m.queue_dropped);
                    continue;
                }
                let job = Job {
                    src: p.src,
                    dst: p.dst,
                    src_port: p.src_port,
                    dst_port: p.dst_port,
                    blockable: p.blockable,
                    tcp: p.tcp,
                    opening,
                    payload: p.payload.into(),
                };
                q.fetch_add(n, Ordering::Relaxed);
                add(&m.queued);
                match txs[p.worker(txs.len())].try_send(job) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        q.fetch_sub(n, Ordering::Relaxed);
                        m.queued.fetch_sub(1, Ordering::Relaxed);
                        add(&m.queue_dropped);
                    }
                    Err(TrySendError::Disconnected(_)) => return Err("a worker thread died".into()),
                }
            }
            note_kernel(&mut cap, m);
            Ok(())
        })
        .expect("spawn capture");

    Running {
        stop,
        capture: Some(capture),
        workers: handles,
        sensor: held,
    }
}

fn note_kernel(cap: &mut pcap::Capture<pcap::Active>, m: &Stats) {
    if let Ok(st) = cap.stats() {
        m.kernel_dropped
            .store(st.dropped as u64 + st.if_dropped as u64, Ordering::Relaxed);
    }
}

/// How often connections are checked for silence.
const EXPIRE_EVERY: Duration = Duration::from_secs(1);

/// A panic costs the packet that caused it, not the worker: an attacker who
/// finds one must not be able to switch the sensor off with it.
fn worker(sensor: &Sensor, rx: Receiver<Job>, bytes: &AtomicUsize, caps: Caps) {
    let mut insp = Inspector::new(&sensor.matcher, caps);
    let mut next_expire = Instant::now() + EXPIRE_EVERY;
    let mut stopping = false;
    while !stopping {
        let wait = next_expire.saturating_duration_since(Instant::now());
        let job = if wait.is_zero() {
            next_expire = Instant::now() + EXPIRE_EVERY;
            None
        } else {
            match rx.recv_timeout(wait) {
                Ok(job) => Some(job),
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    stopping = true;
                    None
                }
            }
        };
        #[cfg(feature = "fault")]
        if (job.as_ref()).is_some_and(|j| j.payload.starts_with(b"KILL-WORKER")) {
            return;
        }
        let r = catch_unwind(AssertUnwindSafe(|| match &job {
            Some(job) => {
                #[cfg(feature = "fault")]
                fault(sensor, &job.payload);
                sensor.inspect(&job.packet(), job.opening, &mut insp);
            }
            // At the end nothing more is coming on any connection.
            None if stopping => sensor.expire(&mut insp, Instant::now() + caps.idle),
            None => sensor.expire(&mut insp, Instant::now()),
        }));
        if let Some(job) = &job {
            bytes.fetch_sub(job.payload.len(), Ordering::Relaxed);
            sensor.stats.queued.fetch_sub(1, Ordering::Relaxed);
        }
        if r.is_err() {
            // Whatever state it left behind is not to be trusted.
            insp = Inspector::new(&sensor.matcher, caps);
            add(&sensor.stats.flow_resets);
            if job.is_some() {
                add(&sensor.stats.panics);
            }
        }
    }
}

/// What the live tests can ask for by payload.
#[cfg(feature = "fault")]
fn fault(sensor: &Sensor, payload: &[u8]) {
    assert!(!payload.starts_with(b"PANIC-WORKER"), "injected fault");
    if payload.starts_with(b"STALL-WORKER") {
        std::thread::sleep(Duration::from_secs(1));
    }
    if let (true, Some(b)) = (payload.starts_with(b"KILL-BLOCKER"), &sensor.blocker) {
        b.block(crate::blocker::Request {
            ip: "192.0.2.66".into(),
            attack: "KILL-BLOCKER".into(),
            port: 80,
            response_time: 0.0,
            dst: "192.0.2.1".into(),
            src_port: 1,
            proven: false,
            asked: std::time::Instant::now(),
        });
    }
    if let (true, Some(s)) = (payload.starts_with(b"KILL-SIEM"), &sensor.siem) {
        s.emit(serde_json::json!({"payload": "KILL-SIEM"}));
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

impl Running {
    /// Which thread has died, if one has. A sensor that captures but no
    /// longer inspects, blocks or reports is as good as stopped, and looks
    /// healthy: the caller ends the process so the service manager restarts it.
    pub fn failure(&mut self) -> Option<String> {
        if self.stop.load(Ordering::Relaxed) {
            return None; // they are finishing because they were asked to
        }
        if self.capture.as_ref().is_some_and(|h| h.is_finished()) {
            let h = self.capture.take().expect("checked");
            return match h.join() {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e),
                Err(_) => Some("capture thread panicked".into()),
            };
        }
        if let Some(w) = self.workers.iter().find(|w| w.is_finished()) {
            return Some(format!("{} died", w.thread().name().unwrap_or("a worker")));
        }
        if self.sensor.blocker.as_ref().is_some_and(|b| !b.alive()) {
            return Some("the blocker thread died".into());
        }
        if self.sensor.siem.as_ref().is_some_and(|s| !s.alive()) {
            return Some("the SIEM thread died".into());
        }
        None
    }

    /// Stop capturing, let the workers drain the queue, join everything.
    pub fn shutdown(mut self, timeout: Duration) -> Option<String> {
        self.stop.store(true, Ordering::Relaxed);
        let mut failure = None;
        if let Some(h) = self.capture.take() {
            match h.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => failure = Some(e),
                Err(_) => failure = Some("capture thread panicked".into()),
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

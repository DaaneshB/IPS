//! `ipsd run`: startup checks, banner, capture, heartbeat, shutdown.
//! The refusals and messages follow the Python sensor's (`sniffer.py`);
//! where a command is named, it is ipsd's own.

use crate::{env, parse_flags, rules_path, USAGE};
use anyhow::Result;
use ips_core::blocker::{Blocker, Core};
use ips_core::capture::{self, default_interface, is_loopback};
use ips_core::config::Config;
use ips_core::firewall::{Backend, SystemRunner};
use ips_core::health::{self, Health};
use ips_core::logger::{Fields, Logger};
use ips_core::sensor::Sensor;
use ips_core::siem::{self, Siem};
use ips_core::stats::Snapshot;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

const PORT_NAMES: [(u16, &str); 9] = [
    (21, "FTP"),
    (22, "SSH"),
    (25, "SMTP"),
    (80, "HTTP"),
    (389, "LDAP"),
    (443, "HTTPS"),
    (636, "LDAP-SSL"),
    (3306, "MySQL"),
    (5432, "PostgreSQL"),
];

fn describe_ports(ports: &[u16]) -> String {
    let parts: Vec<String> = ports
        .iter()
        .map(|p| match PORT_NAMES.iter().find(|(n, _)| n == p) {
            Some((_, name)) => format!("{p} ({name})"),
            None => p.to_string(),
        })
        .collect();
    if parts.is_empty() {
        "none".into()
    } else {
        parts.join(", ")
    }
}

fn refuse_block_on_live(interface: &str) -> String {
    format!(
        "Refusing to start.\n\n  Mode 'block' on interface {interface:?}, which is not loopback.\n\n\
         A detection installs a real firewall rule against the source address.\n\
         On Windows that rule persists across reboots. If a signature fires on\n\
         your default gateway or DNS resolver, this machine loses the network and\n\
         stays that way.\n\nPick one:\n\
         \x20 IPS_MODE=alert                 detect and log, install nothing  <- start here\n\
         \x20 IPS_ALLOWED_IPS=<gw>,<dns>     never block these\n\
         \x20 IPS_CONFIRM_BLOCK=1            yes, really block on live traffic\n\n\
         Anything already blocked:  ipsd list"
    )
}

fn refuse_block_without_allowlist(interface: &str) -> String {
    format!(
        "Refusing to start.\n\n  Mode 'block' on interface {interface:?} with an empty IPS_ALLOWED_IPS.\n\n\
         Your own address would be blockable. A few forged packets carrying a\n\
         signature are enough to firewall you off this machine.\n\n\
         \x20 IPS_ALLOWED_IPS=<your ip>,<gw>,<dns>"
    )
}

fn refuse_uncapped_iptables(interface: &str) -> String {
    format!(
        "Refusing to start.\n\n  Mode 'block' with IPS_FIREWALL=iptables on interface {interface:?}.\n\n\
         Each block would be a permanent INPUT rule with no timeout and no cap.\n\
         On an internet-facing host that is thousands of rules a day.\n\n\
         \x20 IPS_FIREWALL=nftables   (apt install nftables; IPS_BLOCK_TIMEOUT, IPS_BLOCK_MAX)"
    )
}

/// Why block mode must not start on this interface. On loopback it always
/// may: nothing there belongs to anyone else.
fn unsafe_to_block(cfg: &Config, interface: &str) -> Option<String> {
    if cfg.mode != "block" || is_loopback(interface) {
        None
    } else if !cfg.confirm_block {
        Some(refuse_block_on_live(interface))
    } else if !cfg.operator_allowlist {
        Some(refuse_block_without_allowlist(interface))
    } else if cfg.firewall == "iptables" && !cfg!(windows) {
        Some(refuse_uncapped_iptables(interface))
    } else {
        None
    }
}

/// `println!` panics when nobody reads stdout any more, and would take the
/// shutdown, with its last counts, down with it.
macro_rules! say {
    ($($t:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stdout(), $($t)*);
    }};
}

/// The same for `eprintln!`, which would change the exit code to 101.
macro_rules! complain {
    ($($t:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), $($t)*);
    }};
}

/// How often lost packets are reported, when there are any.
const LOSS_INTERVAL: Duration = Duration::from_secs(5);

/// Give up what the sensor does not need, once the capture is open and
/// before any thread exists. Returns the line for the log.
#[cfg(target_os = "linux")]
fn lock_down(cap: &capture::Opened, block: bool) -> std::io::Result<&'static str> {
    use ips_core::caps::{drop_caps, CAP_NET_ADMIN, CAP_NET_RAW};
    // The firewall tools need NET_ADMIN, and iptables-legacy NET_RAW as well.
    if !block {
        drop_caps(&[CAP_NET_RAW, CAP_NET_ADMIN])?;
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        use std::os::fd::AsRawFd;
        ips_core::lockdown::receive_only(cap.cap.as_raw_fd(), block)?;
        Ok(if block {
            "Capture socket is receive-only; network capabilities are kept for the firewall tools"
        } else {
            "Capture socket is receive-only and network capabilities are dropped"
        })
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = cap;
        Ok("The capture socket can still send: ipsd has no receive-only filter for this CPU")
    }
}

/// One line when packets went by without being inspected. The SIEM counts
/// these as the sensor dropping packets, so the first words are fixed.
fn warn_lost(logger: &Logger, last: &mut Snapshot, st: Snapshot) {
    let lost = st.lost().saturating_sub(last.lost());
    if lost > 0 {
        let msg = format!(
            "NOT INSPECTED: {lost} packet(s) (since the start: kernel {}, queue {}, panics {})",
            st.kernel_dropped, st.queue_dropped, st.panics
        );
        logger.event("WARNING", &msg, Fields::default());
    }
    *last = st;
}

/// The once-a-minute report, and what it last said.
struct Reporter {
    file: PathBuf,
    mode: String,
    interface: String,
    rules: usize,
    rules_hash: String,
    started: Instant,
    last: Snapshot,
    last_log_lost: u64,
    last_untold: u64,
    last_blocks_failed: u64,
    last_unchecked: u64,
    save_failed: bool,
}

impl Reporter {
    fn report(&mut self, sensor: &Sensor, packets: Snapshot, stopped: bool) {
        let log_lost = sensor.logger.lost.load(Ordering::Relaxed);
        let (written, lines, folded, untold) = {
            let g = sensor.gate.lock().unwrap_or_else(|e| e.into_inner());
            (g.written, g.repeat_lines, g.folded, g.untold)
        };
        let blocks = sensor.blocker.as_ref().map(|b| &b.core);
        let refused = blocks.map_or(0, |c| c.refused.load(Ordering::Relaxed));
        let failed = blocks.map_or(0, |c| c.failed.load(Ordering::Relaxed));
        let unchecked = blocks.map_or(0, |c| c.unchecked.load(Ordering::Relaxed));
        let h = Health {
            time_ms: chrono::Local::now().timestamp_millis(),
            uptime_s: self.started.elapsed().as_secs(),
            mode: self.mode.clone(),
            interface: self.interface.clone(),
            rules: self.rules,
            rules_hash: self.rules_hash.clone(),
            packets,
            lost_now: packets.lost().saturating_sub(self.last.lost()),
            alerts_written: written,
            alert_repeat_lines: lines,
            alerts_folded: folded,
            alerts_untold: untold,
            alerts_untold_now: untold.saturating_sub(self.last_untold),
            log_lines_lost: log_lost,
            log_lines_lost_now: log_lost.saturating_sub(self.last_log_lost),
            siem_dropped: sensor
                .siem
                .as_ref()
                .map_or(0, |s| s.dropped.load(Ordering::Relaxed)),
            blocked: blocks.map_or(0, |c| c.blocked_now()),
            blocks_refused: refused,
            blocks_failed: failed,
            blocks_failed_now: failed.saturating_sub(self.last_blocks_failed),
            firewall_unchecked_now: unchecked.saturating_sub(self.last_unchecked),
            stopped,
        };
        self.last = packets;
        self.last_log_lost = log_lost;
        self.last_untold = untold;
        self.last_blocks_failed = failed;
        self.last_unchecked = unchecked;
        let level = if h.problems().is_empty() {
            "INFO"
        } else {
            "WARNING"
        };
        sensor.logger.event(level, &h.message(), Fields::default());
        if let Err(e) = h.save(&self.file) {
            if !std::mem::replace(&mut self.save_failed, true) {
                let why = format!("Cannot write {}: {e}", self.file.display());
                sensor.logger.event("ERROR", &why, Fields::default());
            }
        } else {
            self.save_failed = false;
        }
    }
}

pub fn run(args: &[String]) -> Result<ExitCode> {
    let flags = parse_flags(args, &["--rules", "--seconds"], &[])?;
    let seconds: Option<f64> = match flags.get("--seconds") {
        Some(v) => Some(
            v.parse()
                .map_err(|_| anyhow::anyhow!("--seconds needs a number\n{USAGE}"))?,
        ),
        None => None,
    };
    let cfg = Config::from_env(&env, &rules_path(&flags))?;
    let interface = cfg
        .interface_override
        .clone()
        .unwrap_or_else(default_interface);

    // Checked before the banner, so a refusal is the only thing printed.
    if let Some(why) = unsafe_to_block(&cfg, &interface) {
        complain!("{why}");
        return Ok(ExitCode::from(2));
    }
    let names = capture::interfaces();
    if !names.is_empty() && !names.contains(&interface) {
        let listing: Vec<String> = names.iter().map(|n| format!("    {n}")).collect();
        complain!(
            "Refusing to start.\n\n  Interface {interface:?} does not exist on this machine.\n\n\
             Available:\n{}\n\nSet one with IPS_INTERFACE. On Windows, loopback capture needs the\n\
             Npcap loopback adapter, which is an option in the Npcap installer.",
            listing.join("\n")
        );
        return Ok(ExitCode::from(2));
    }
    #[cfg(target_os = "linux")]
    if cfg.mode == "block" && !ips_core::caps::has(ips_core::caps::CAP_NET_ADMIN) {
        complain!(
            "Refusing to start.\n\n  Mode 'block' without the right to change the firewall (CAP_NET_ADMIN).\n\n\
             Every block would fail. Run as root, or add CAP_NET_ADMIN to\n\
             AmbientCapabilities= and CapabilityBoundingSet= in ipsd.service."
        );
        return Ok(ExitCode::from(2));
    }
    // Before the lockdown, which may stop DNS from working.
    let siem_addrs = siem::resolve(cfg.siem_emit, &cfg.siem_host, &cfg.siem_port);
    let unresolved = cfg.siem_emit && siem_addrs.is_empty();
    let siem_host = cfg.siem_host.clone();
    let sensor_blocks = cfg.mode == "block";
    let opened = match capture::open(&interface, &cfg.bpf_filter) {
        Ok(c) => c,
        Err(e) => {
            complain!(
                "Refusing to start.\n\n  Could not capture on {interface:?}: {e}\n\n  Filter: {}\n\n\
                 Capturing needs root or CAP_NET_RAW on Linux (see deploy/ipsd.service), and an\n\
                 elevated prompt on Windows unless Npcap was installed without the\n\
                 Administrators-only restriction.",
                if cfg.bpf_filter.is_empty() { "(none)" } else { &cfg.bpf_filter }
            );
            return Ok(ExitCode::from(2));
        }
    };

    #[cfg(target_os = "linux")]
    let locked = match lock_down(&opened, cfg.mode == "block") {
        Ok(line) => line,
        Err(e) => {
            complain!(
                "Refusing to start.\n\n  Could not make the capture socket receive-only: {e}\n\n\
                 Without that, someone who takes over this process can send forged packets\n\
                 from this machine. It needs a kernel with seccomp filters."
            );
            return Ok(ExitCode::from(2));
        }
    };
    #[cfg(not(target_os = "linux"))]
    let locked = "The capture handle can still send: receive-only is available on Linux";

    let logger = Arc::new(Logger::new(Some(cfg.log_file.clone()), true));
    let backend = Backend::from_config(&cfg.firewall);
    let blocker = (cfg.mode == "block").then(|| {
        Core::new(
            backend,
            &cfg.conntrack_check,
            cfg.block_timeout_seconds,
            cfg.block_max,
            Arc::new(SystemRunner),
            logger.clone(),
        )
    });
    if let Some(Err(why)) = blocker.as_ref().map(|core| core.prepare(&cfg.allowed)) {
        complain!("Refusing to start.\n\n  Mode 'block', but {why}");
        logger.event(
            "ERROR",
            &format!("Failed to block: {}", why.replace("\n ", "")),
            Fields::default(),
        );
        return Ok(ExitCode::from(2));
    }
    let blocker = blocker.map(Blocker::start);
    let siem = Siem::start(
        cfg.siem_emit,
        &cfg.siem_host,
        &cfg.siem_port,
        siem_addrs,
        logger.clone(),
    );
    let workers = cfg.num_workers as usize;
    let queue_max = cfg.queue_maxsize as usize;
    let heartbeat = cfg.heartbeat_seconds;

    say!(
        "\n{}\nSIGNATURE-BASED INTRUSION PREVENTION SYSTEM (IPS) -- ipsd\n{}",
        "=".repeat(60),
        "=".repeat(60)
    );
    logger.info("Pattern matcher initialized using Aho-Corasick algorithm");
    let scope = if is_loopback(&interface) {
        "loopback"
    } else {
        "LIVE TRAFFIC"
    };
    logger.info(&format!("IPS started on interface {interface} ({scope})"));
    if cfg.mode == "block" {
        logger.info(
            "Response: BLOCK -- detections install firewall rules. Undo with: ipsd unblock --all",
        );
    } else {
        logger.info(
            "Response: ALERT only -- detections are logged, no firewall rules are installed. \
             Blocks from an earlier run stay until they end or: ipsd unblock --all",
        );
    }
    logger.info(locked);
    if unresolved {
        let then = if sensor_blocks {
            "it is tried again for every connection"
        } else {
            "in alert mode that works only at startup, so nothing is sent until ipsd is restarted; \
             an address instead of a name avoids this"
        };
        let msg = format!("Cannot look up the SIEM host {siem_host}: {then}");
        logger.event("WARNING", &msg, Fields::default());
    }
    if let Some(why) = &opened.narrow {
        let msg = format!("Limited capture on this link: {why}");
        logger.event("WARNING", &msg, Fields::default());
    }
    if !opened.origin.is_known() {
        logger.info(capture::NO_PROOF);
    }
    logger.info(&format!("Loaded {} attack signatures", cfg.rules.len()));
    logger.info(&format!(
        "Mode: {} | Threshold: {} hits in {}s | Workers: {workers}",
        cfg.mode, cfg.threshold_count, cfg.threshold_window_seconds
    ));
    logger.info(&format!(
        "Allowlisted networks: {}",
        cfg.allowed_nets.join(", ")
    ));
    say!(
        "\nMonitoring ports: {}",
        describe_ports(&cfg.monitored_ports)
    );
    for (port, like, n) in &cfg.extra_ports {
        say!("  + {port} via IPS_EXTRA_PORTS, inheriting {n} signature(s) from port {like}");
    }
    say!("\nPress Ctrl+C to stop...\n");

    let started = Instant::now();
    let mut reporter = Reporter {
        file: health::file_for(&cfg.log_file),
        mode: cfg.mode.clone(),
        interface: interface.clone(),
        rules: cfg.rules.len(),
        rules_hash: health::hash(&serde_json::to_vec(&cfg.rules)?),
        started,
        last: Snapshot::default(),
        last_log_lost: 0,
        last_untold: 0,
        last_blocks_failed: 0,
        last_unchecked: 0,
        save_failed: false,
    };
    let mut sensor = Sensor::new(cfg, blocker, siem, logger.clone())?;
    sensor.interface = interface.clone();
    let sensor = Arc::new(sensor);
    let mut running = capture::start(opened, sensor.clone(), workers, queue_max);
    let stop = running.stop.clone();
    let interrupted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let (stop, interrupted) = (stop.clone(), interrupted.clone());
        let _ = ctrlc::set_handler(move || {
            interrupted.store(true, Ordering::SeqCst); // Ctrl+C, or SIGTERM from systemd/docker
            stop.store(true, Ordering::SeqCst);
        });
    }

    reporter.report(&sensor, sensor.stats.snapshot(), false);
    let mut next_health = started + health::EVERY;
    let mut next_loss = started + LOSS_INTERVAL;
    let mut next_flush = started;
    let deadline = seconds.map(|s| started + Duration::from_secs_f64(s));
    let mut next_beat = (heartbeat > 0.0).then(|| started + Duration::from_secs_f64(heartbeat));
    let mut failure = None;
    let (mut last, mut last_beat) = (Snapshot::default(), 0);
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
        if let Some(f) = running.failure() {
            failure = Some(f);
            break;
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            logger.info(&format!(
                "Capture timeout of {}s reached",
                seconds.unwrap_or_default()
            ));
            break;
        }
        let now = Instant::now();
        if now >= next_flush {
            next_flush = now + Duration::from_secs(1);
            sensor.flush_alerts(false);
        }
        if now >= next_loss {
            next_loss = now + LOSS_INTERVAL;
            warn_lost(&logger, &mut last, sensor.stats.snapshot());
        }
        if now >= next_health {
            next_health = now + health::EVERY;
            reporter.report(&sensor, sensor.stats.snapshot(), false);
        }
        if let Some(beat) = next_beat {
            if now >= beat {
                let st = sensor.stats.snapshot();
                let rate = (st.captured - last_beat) as f64 / heartbeat;
                last_beat = st.captured;
                let mut detail = format!(
                    "{} captured, {} inspected, {rate:.0}/s",
                    st.captured, st.inspected
                );
                if st.captured == 0 {
                    detail += " -- nothing seen yet";
                }
                logger.info(&format!("sniffing -- {detail}"));
                let mut b = beat + Duration::from_secs_f64(heartbeat);
                if b < now {
                    b = now + Duration::from_secs_f64(heartbeat);
                }
                next_beat = Some(b);
            }
        }
    }
    if interrupted.load(Ordering::SeqCst) {
        say!();
        logger.info("Interrupt received, stopping capture");
    }
    let alive_failure = running.shutdown(Duration::from_secs(2));
    let failure = failure.or(alive_failure);
    if let Some(b) = &sensor.blocker {
        b.stop(Duration::from_secs(1));
    }
    if let Some(s) = &sensor.siem {
        s.stop(Duration::from_secs(2));
    }

    sensor.flush_alerts(true);
    let mut st = sensor.stats.snapshot();
    // Nobody will look at what is still waiting.
    st.queue_dropped += std::mem::take(&mut st.queued);
    warn_lost(&logger, &mut last, st);
    if let Some(f) = &failure {
        logger.event(
            "ERROR",
            &format!("ipsd is stopping: {f}"),
            Fields::default(),
        );
    }
    reporter.report(&sensor, st, true);
    say!(
        "\n{}\nIPS SHUTDOWN - PERFORMANCE SUMMARY\n{}",
        "=".repeat(60),
        "=".repeat(60)
    );
    logger.info(&format!(
        "IPS stopped. Statistics: {}",
        serde_json::json!({"packets": st, "threshold": sensor.threshold.stats()})
    ));
    say!("Total Packets Captured: {}", st.captured);
    say!("Total Packets Processed: {}", st.inspected);
    say!(
        "Without Payload / Other Protocol: {} / {}",
        st.empty,
        st.other
    );
    say!("Dropped At The Queue: {}", st.queue_dropped);
    say!("Dropped By The Kernel: {}", st.kernel_dropped);
    say!(
        "Fragments / Unparsed / Panics: {} / {} / {}",
        st.fragments,
        st.unparsed,
        st.panics
    );
    say!("Unaccounted For: {}", st.unaccounted());
    say!("Avg Detection Time: {:.4}ms", st.avg_detection_time_ms);
    say!("Worker Threads: {workers}\n{}\n", "=".repeat(60));

    if let Some(f) = failure {
        complain!("\nCAPTURE FAILED -- {f}\n\n  Interface: {interface:?}");
        return Ok(ExitCode::from(3));
    }
    if st.captured == 0 && !interrupted.load(Ordering::SeqCst) {
        complain!(
            "\nWARNING: capture ran for {:.1}s and inspected no packets.\n  Interface: {interface:?}\n\
             Most likely the filter excludes everything on this link, the traffic never crosses\n\
             this interface, or the process lacks capture privileges.",
            started.elapsed().as_secs_f64()
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_mode_on_a_real_interface_needs_everything_said() {
        let ask = |interface: &str, set: &[(&str, &str)]| {
            let env = |name: &str| {
                let found = set.iter().find(|(n, _)| *n == name);
                found.map(|(_, v)| v.to_string())
            };
            let rules = concat!(env!("CARGO_MANIFEST_DIR"), "/../Configurations/rules.json");
            let cfg = Config::from_env(&env, rules.as_ref()).unwrap();
            unsafe_to_block(&cfg, interface)
        };
        let block = ("IPS_MODE", "block");
        let sure = ("IPS_CONFIRM_BLOCK", "1");
        let mine = ("IPS_ALLOWED_IPS", "198.51.100.7");
        let refused = |set: &[(&str, &str)], hint: &str| {
            let why = ask("eth0", set).unwrap();
            assert!(why.contains(hint), "{why}");
            assert_eq!(ask("lo", set), None);
        };
        refused(&[block, mine], "IPS_CONFIRM_BLOCK=1");
        refused(&[block, sure], "with an empty IPS_ALLOWED_IPS");
        if !cfg!(windows) {
            let uncapped = ("IPS_FIREWALL", "iptables");
            refused(&[block, sure, mine, uncapped], "IPS_FIREWALL=nftables");
        }
        assert_eq!(ask("eth0", &[block, sure, mine]), None);
        assert_eq!(ask("eth0", &[]), None, "alert mode");
    }
}

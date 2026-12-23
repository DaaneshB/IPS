//! `ipsd run`: startup checks, banner, capture, heartbeat, shutdown.
//! The refusals and messages follow the Python sensor's (`sniffer.py`);
//! where a command is named, it is ipsd's own.

use crate::{env, parse_flags, rules_path, USAGE};
use anyhow::Result;
use ips_core::blocker::{Blocker, Core};
use ips_core::capture::{self, default_interface, is_loopback};
use ips_core::config::Config;
use ips_core::firewall::{Backend, SystemRunner};
use ips_core::logger::Logger;
use ips_core::sensor::Sensor;
use ips_core::siem::Siem;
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
         \x20 IPS_FIREWALL=ipset   (apt install ipset; IPS_BLOCK_TIMEOUT, IPS_BLOCK_MAX)"
    )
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
    if cfg.mode == "block" && !is_loopback(&interface) && !cfg.confirm_block {
        eprintln!("{}", refuse_block_on_live(&interface));
        return Ok(ExitCode::from(2));
    }
    if cfg.mode == "block" && !is_loopback(&interface) && !cfg.operator_allowlist {
        eprintln!("{}", refuse_block_without_allowlist(&interface));
        return Ok(ExitCode::from(2));
    }
    if cfg.mode == "block"
        && !cfg!(windows)
        && cfg.firewall == "iptables"
        && !is_loopback(&interface)
    {
        eprintln!("{}", refuse_uncapped_iptables(&interface));
        return Ok(ExitCode::from(2));
    }
    let names = capture::interfaces();
    if !names.is_empty() && !names.contains(&interface) {
        let listing: Vec<String> = names.iter().map(|n| format!("    {n}")).collect();
        eprintln!(
            "Refusing to start.\n\n  Interface {interface:?} does not exist on this machine.\n\n\
             Available:\n{}\n\nSet one with IPS_INTERFACE. On Windows, loopback capture needs the\n\
             Npcap loopback adapter, which is an option in the Npcap installer.",
            listing.join("\n")
        );
        return Ok(ExitCode::from(2));
    }
    let (cap, link) = match capture::open(&interface, &cfg.bpf_filter) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "Refusing to start.\n\n  Could not capture on {interface:?}: {e}\n\n  Filter: {}\n\n\
                 Capturing needs root or CAP_NET_RAW on Linux (see deploy/ipsd.service), and an\n\
                 elevated prompt on Windows unless Npcap was installed without the\n\
                 Administrators-only restriction.",
                if cfg.bpf_filter.is_empty() { "(none)" } else { &cfg.bpf_filter }
            );
            return Ok(ExitCode::from(2));
        }
    };

    let logger = Arc::new(Logger::new(Some(cfg.log_file.clone()), true));
    let backend = Backend::from_config(&cfg.firewall);
    let blocker = (cfg.mode == "block").then(|| {
        Blocker::start(Core::new(
            backend,
            &cfg.conntrack_check,
            cfg.block_timeout_seconds,
            cfg.block_max,
            Arc::new(SystemRunner),
            logger.clone(),
        ))
    });
    let siem = Siem::start(cfg.siem_emit, &cfg.siem_host, &cfg.siem_port);
    let workers = cfg.num_workers as usize;
    let queue_max = cfg.queue_maxsize as usize;
    let heartbeat = cfg.heartbeat_seconds;

    println!(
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
        logger
            .info("Response: ALERT only -- detections are logged, no firewall rules are installed");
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
    println!(
        "\nMonitoring ports: {}",
        describe_ports(&cfg.monitored_ports)
    );
    for (port, like, n) in &cfg.extra_ports {
        println!("  + {port} via IPS_EXTRA_PORTS, inheriting {n} signature(s) from port {like}");
    }
    println!("\nPress Ctrl+C to stop...\n");

    let sensor = Arc::new(Sensor::new(cfg, blocker, siem, logger.clone())?);
    let mut running = capture::start(cap, link, sensor.clone(), workers, queue_max);
    let stop = running.stop.clone();
    let interrupted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let (stop, interrupted) = (stop.clone(), interrupted.clone());
        let _ = ctrlc::set_handler(move || {
            interrupted.store(true, Ordering::SeqCst); // Ctrl+C, or SIGTERM from systemd/docker
            stop.store(true, Ordering::SeqCst);
        });
    }

    let started = Instant::now();
    let deadline = seconds.map(|s| started + Duration::from_secs_f64(s));
    let mut next_beat = (heartbeat > 0.0).then(|| started + Duration::from_secs_f64(heartbeat));
    let mut failure = None;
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
        if let Some(beat) = next_beat {
            let now = Instant::now();
            if now >= beat {
                let st = sensor.metrics.stats();
                let captured = running.counters.captured.load(Ordering::Relaxed);
                let queued = running.queued.load(Ordering::Relaxed);
                let mut detail = format!(
                    "{} packets, {}/s",
                    st.packets_processed, st.packets_per_second
                );
                if captured != st.packets_processed {
                    detail = format!(
                        "{captured} captured, {} inspected, {}/s",
                        st.packets_processed, st.packets_per_second
                    );
                }
                if queued > 0 {
                    detail += &format!(", {queued} queued");
                }
                if st.packets_processed == 0 && queued == 0 {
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
        println!();
        logger.info("Interrupt received, stopping capture");
    }
    let captured = running.counters.captured.load(Ordering::Relaxed);
    let dropped = running.counters.dropped.load(Ordering::Relaxed);
    let alive_failure = running.shutdown(Duration::from_secs(2));
    let failure = failure.or(alive_failure);
    if let Some(b) = &sensor.blocker {
        b.stop(Duration::from_secs(5));
    }
    if let Some(s) = &sensor.siem {
        s.stop(Duration::from_secs(2));
    }

    let st = sensor.metrics.stats();
    println!(
        "\n{}\nIPS SHUTDOWN - PERFORMANCE SUMMARY\n{}",
        "=".repeat(60),
        "=".repeat(60)
    );
    logger.info(&format!(
        "IPS stopped. Statistics: {}",
        serde_json::json!({"metrics": st, "threshold": sensor.threshold.stats(), "captured": captured, "dropped": dropped})
    ));
    println!("Total Packets Captured: {captured}");
    println!("Total Packets Processed: {}", st.packets_processed);
    println!("Dropped At The Queue: {dropped}");
    println!("Avg Detection Time: {}ms", st.avg_detection_time_ms);
    println!("Worker Threads: {workers}\n{}\n", "=".repeat(60));

    if let Some(f) = failure {
        eprintln!("\nCAPTURE FAILED -- {f}\n\n  Interface: {interface:?}");
        return Ok(ExitCode::from(3));
    }
    if captured == 0 && !interrupted.load(Ordering::SeqCst) {
        eprintln!(
            "\nWARNING: capture ran for {:.1}s and inspected no packets.\n  Interface: {interface:?}\n\
             Most likely the filter excludes everything on this link, the traffic never crosses\n\
             this interface, or the process lacks capture privileges.",
            started.elapsed().as_secs_f64()
        );
    }
    Ok(ExitCode::SUCCESS)
}

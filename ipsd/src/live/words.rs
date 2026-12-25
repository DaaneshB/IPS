//! What a person reads on the console: the opening lines, which also go to
//! the log, and the summary at the end.

use super::startup::Ready;
use ips_core::capture::{self, LOOPBACK};
use ips_core::config::Config;
use ips_core::logger::Fields;
use ips_core::sensor::Sensor;
use ips_core::stats::Snapshot;

const RULE: &str = "============================================================";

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

pub fn opening(cfg: &Config, interface: &str, ready: &Ready) {
    let logger = &ready.logger;
    say!("\n{RULE}\nSIGNATURE-BASED INTRUSION PREVENTION SYSTEM (IPS) -- ipsd\n{RULE}");
    logger.info("Pattern matcher initialized using Aho-Corasick algorithm");
    let scope = if interface == LOOPBACK {
        "loopback"
    } else {
        "LIVE TRAFFIC"
    };
    logger.info(&format!("IPS started on interface {interface} ({scope})"));
    if cfg.mode == "block" {
        logger.info(
            "Response: BLOCK -- sources that reach the threshold are banned. Undo with: ipsd unblock --all",
        );
    } else {
        logger.info(
            "Response: ALERT only -- detections are logged, nobody is banned. \
             Blocks from an earlier run stay until they end or: ipsd unblock --all",
        );
    }
    logger.info(ready.locked);
    if cfg.siem_emit && ready.siem_addrs.is_empty() {
        let then = if cfg.mode == "block" {
            "it is tried again for every connection"
        } else {
            "in alert mode that works only at startup, so nothing is sent until ipsd is restarted; \
             an address instead of a name avoids this"
        };
        let msg = format!("Cannot look up the SIEM host {}: {then}", cfg.siem_host);
        logger.event("WARNING", &msg, Fields::default());
    }
    if let Some(why) = &ready.capture.narrow {
        let msg = format!("Limited capture on this link: {why}");
        logger.event("WARNING", &msg, Fields::default());
    }
    if !ready.capture.origin.is_known() {
        logger.info(capture::NO_PROOF);
    }
    logger.info(&format!("Loaded {} attack signatures", cfg.rules.len()));
    logger.info(&format!(
        "Mode: {} | Threshold: {} hits in {}s | Workers: {}",
        cfg.mode, cfg.threshold_count, cfg.threshold_window_seconds, cfg.num_workers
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
}

/// `st` is the final count.
pub fn summary(sensor: &Sensor, st: &Snapshot) {
    say!("\n{RULE}\nIPS SHUTDOWN - PERFORMANCE SUMMARY\n{RULE}");
    sensor.logger.info(&format!(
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
    say!("Worker Threads: {}\n{RULE}\n", sensor.cfg.num_workers);
}

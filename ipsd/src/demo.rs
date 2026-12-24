//! `ipsd demo`: a recorded capture, played into the live log as if it were
//! arriving now. For showing the SIEM without a network, root or attacks.
//!
//! The alerts are real: each packet goes through the same `Sensor` as in
//! `ipsd run`, folding of repeats included. Nothing is ever blocked, and no
//! line says that anything was.

use crate::{env, open_pcap, parse_flags, rules_path, USAGE};
use anyhow::{bail, Context, Result};
use ips_core::config::Config;
use ips_core::flows::{Handshakes, CAPS};
use ips_core::inspect::Inspector;
use ips_core::logger::Logger;
use ips_core::packet::parse;
use ips_core::sensor::Sensor;
use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn positive(flags: &HashMap<String, String>, name: &str) -> Result<Option<Duration>> {
    let Some(text) = flags.get(name) else {
        return Ok(None);
    };
    let n: f64 = text.parse().unwrap_or(0.0);
    match Duration::try_from_secs_f64(n) {
        Ok(d) if !d.is_zero() => Ok(Some(d)),
        _ => bail!("{name} needs a number above 0\n{USAGE}"),
    }
}

pub fn run(args: &[String]) -> Result<ExitCode> {
    let flags = parse_flags(args, &["--pcap", "--rules", "--rate", "--seconds"], &[])?;
    let pcap = flags
        .get("--pcap")
        .with_context(|| format!("--pcap is required\n{USAGE}"))?;
    let rate = positive(&flags, "--rate")?.map_or(8.0, |d| d.as_secs_f64());
    let pause = Duration::try_from_secs_f64(1.0 / rate).context("--rate is too small")?;
    let length = positive(&flags, "--seconds")?;

    let mut cfg = Config::from_env(&env, &rules_path(&flags))?;
    cfg.mode = "alert".into();
    // The logger only counts lines that it cannot write, which would leave
    // the SIEM waiting for alerts with nothing to show why.
    let mut log = std::fs::OpenOptions::new();
    (log.create(true).append(true).open(&cfg.log_file))
        .with_context(|| format!("cannot write to {}", cfg.log_file))?;
    let logger = Arc::new(Logger::new(Some(cfg.log_file.clone()), true));
    logger.info(&format!(
        "Demo: playing {pcap} at {rate} packets a second. Nothing is captured or blocked"
    ));
    let sensor = Sensor::new(cfg, None, None, logger)?;

    let begin = Instant::now();
    let over = || length.is_some_and(|l| begin.elapsed() >= l);
    let mut flushed = begin;
    while !over() {
        // Each round is new to the sensor, or it would take the packets for
        // repeats of connections that it has seen end.
        let (mut reader, link) = open_pcap(pcap)?;
        let mut shakes = Handshakes::default();
        let mut inspector = Inspector::new(&sensor.matcher, CAPS);
        let mut played = 0u64;
        while let Some(packet) = reader.next_packet() {
            let packet = packet.with_context(|| format!("{pcap}: unreadable packet"))?;
            let Ok(p) = parse(&packet.data, link) else {
                continue;
            };
            let opening = shakes.note(&p, false);
            sensor.inspect(&p, opening, &mut inspector);
            if p.payload.is_empty() {
                continue;
            }
            played += 1;
            if flushed.elapsed() >= Duration::from_secs(1) {
                flushed = Instant::now();
                sensor.flush_alerts(false);
            }
            std::thread::sleep(pause);
            if over() {
                break;
            }
        }
        // What still waits for a missing piece is inspected as it is.
        sensor.expire(&mut inspector, Instant::now() + CAPS.idle);
        if played == 0 {
            bail!("{pcap} has no packet to inspect");
        }
    }
    sensor.flush_alerts(true);
    Ok(ExitCode::SUCCESS)
}

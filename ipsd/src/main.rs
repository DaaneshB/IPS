//! ipsd: the Rust IPS sensor.
//!
//! Commands:
//!
//!   ipsd run [--rules FILE] [--seconds N]          (feature `live`)
//!       Capture on IPS_INTERFACE (default: loopback), inspect, alert and --
//!       with IPS_MODE=block -- block. Same settings, same log lines, same
//!       SIEM messages and the same refusals as the Python sensor.
//!
//!   ipsd list
//!   ipsd unblock ADDRESS... | --all [--dry-run]
//!       Show or remove the firewall rules this IPS installed (only those:
//!       they carry the "IPS Block" comment or rule name, or are in a set or
//!       table of ipsd's own).
//!
//!   ipsd status [--file FILE]
//!       What the running sensor last reported. Exit code 0 working, 1 working
//!       but lost packets, log lines or blocks, or could not check the
//!       firewall, 2 stopped or silent for three minutes.
//!
//!   ipsd replay --pcap FILE [--rules FILE] [--events FILE|-] [--log FILE] [--ndjson FILE]
//!              [--no-reassembly]
//!       Run every packet of a capture through extraction and matching,
//!       following connections as `run` does, and write what it found. Configuration is
//!       read from the same IPS_* variables. Replay never blocks: the
//!       `blocked` field of every SIEM message is false. --no-reassembly
//!       looks at each packet alone, as the Python sensor does.
//!
//!   ipsd match [--rules FILE]
//!       Which rules a payload trips. One JSON object a line on stdin,
//!       {"payload": "GET /...", "port": 80}; for each, one line on stdout,
//!       [{"name": ..., "pattern": ...}, ...], in the order an alert names
//!       them. The SIEM's and labctl's tests ask this way.
//!
//!   ipsd demo --pcap FILE [--rules FILE] [--rate N] [--seconds N]
//!       Play a capture into IPS_LOG_FILE, over and over, as if its packets
//!       were arriving now: N a second (default 8), for N seconds (default
//!       until Ctrl+C). See demo.rs.
//!
//!   ipsd config --dump [--rules FILE]
//!       Print the configuration the environment produces, as JSON, or
//!       {"error": ...} with the Python sensor's refusal text.
//!
//! The rules file defaults to Configurations/rules.json under the current
//! directory (run from IPS/).

use anyhow::{bail, Context, Result};
use chrono::{Local, TimeZone};
use ips_core::config::Config;
use ips_core::events::{alert_line, siem_message, EvalEvent};
use ips_core::firewall::{self, Backend, SystemRunner};
use ips_core::flows::{Handshakes, CAPS};
use ips_core::health;
use ips_core::inspect::Inspector;
use ips_core::matcher::Matcher;
use ips_core::packet::{parse, Extracted, Link};
use ips_core::rules::Rule;
use ips_core::stats::Stats;
use pcap_file::pcap::PcapReader;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

pub(crate) const USAGE: &str = "usage: ipsd run [--rules FILE] [--seconds N]\n       ipsd replay --pcap FILE [--rules FILE] [--events FILE|-] [--log FILE] [--ndjson FILE] [--no-reassembly]\n       ipsd match [--rules FILE]\n       ipsd demo --pcap FILE [--rules FILE] [--rate N] [--seconds N]\n       ipsd config --dump [--rules FILE]\n       ipsd status [--file FILE]\n       ipsd list\n       ipsd unblock ADDRESS... | --all [--dry-run]";

pub(crate) fn parse_flags(
    args: &[String],
    known: &[&str],
    switches: &[&str],
) -> Result<HashMap<String, String>> {
    let mut out = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if switches.contains(&a.as_str()) {
            out.insert(a.clone(), String::new());
            i += 1;
        } else if known.contains(&a.as_str()) {
            let v = args
                .get(i + 1)
                .with_context(|| format!("{a} needs a value"))?;
            out.insert(a.clone(), v.clone());
            i += 2;
        } else {
            bail!("unknown argument {a:?}\n{USAGE}");
        }
    }
    Ok(out)
}

pub(crate) fn rules_path(flags: &HashMap<String, String>) -> PathBuf {
    flags
        .get("--rules")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("Configurations").join("rules.json"))
}

pub(crate) fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn config_dump(args: &[String]) -> Result<ExitCode> {
    let flags = parse_flags(args, &["--rules"], &["--dump"])?;
    if !flags.contains_key("--dump") {
        bail!("{USAGE}");
    }
    match Config::from_env(&env, &rules_path(&flags)) {
        Ok(cfg) => {
            println!("{}", serde_json::to_string(&cfg)?);
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            println!("{}", json!({ "error": e.to_string() }));
            Ok(ExitCode::from(1))
        }
    }
}

/// `ipsd match`: see the top of this file.
fn match_payloads(args: &[String]) -> Result<ExitCode> {
    #[derive(serde::Deserialize)]
    struct Question {
        payload: String,
        port: u16,
    }
    let flags = parse_flags(args, &["--rules"], &[])?;
    let cfg = Config::from_env(&env, &rules_path(&flags))?;
    let matcher = Matcher::new(cfg.rules, cfg.decode_payloads)?;
    let mut out = std::io::stdout().lock();
    for (n, line) in std::io::stdin().lock().lines().enumerate() {
        let q: Question = serde_json::from_str(&line?)
            .with_context(|| format!("line {}: not a payload and a port", n + 1))?;
        let found: Vec<_> = (matcher.find_all(&q.payload, q.port).iter())
            .map(|r| json!({"name": r.name, "pattern": r.pattern}))
            .collect();
        writeln!(out, "{}", json!(found))?;
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn open_pcap(path: &str) -> Result<(PcapReader<BufReader<File>>, Link)> {
    let file = File::open(path).with_context(|| format!("cannot read {path}"))?;
    let reader = PcapReader::new(BufReader::new(file))
        .with_context(|| format!("{path} is not a classic pcap file (pcapng is not read yet)"))?;
    let dlt = reader.header().datalink;
    let Some(link) = Link::from_linktype(u32::from(dlt) as i32) else {
        bail!("{path}: link type {dlt:?} is not supported (Ethernet, raw IP, loopback/NULL, Linux cooked)");
    };
    Ok((reader, link))
}

fn open_out(path: Option<&String>) -> Result<Option<Box<dyn Write>>> {
    Ok(match path.map(String::as_str) {
        None => None,
        Some("-") => Some(Box::new(BufWriter::new(std::io::stdout().lock()))),
        Some(p) => Some(Box::new(BufWriter::new(
            File::create(p).with_context(|| format!("cannot write {p}"))?,
        ))),
    })
}

/// `%Y-%m-%d %H:%M:%S.mmm` in local time, the Python line's format. Replay
/// stamps a line with the packet's capture time, not the wall clock, so the
/// same pcap gives the same log.
fn stamp(ts: Duration) -> String {
    let nanos = ts.subsec_nanos();
    match Local.timestamp_opt(ts.as_secs() as i64, nanos) {
        chrono::LocalResult::Single(t) | chrono::LocalResult::Ambiguous(t, _) => {
            t.format("%Y-%m-%d %H:%M:%S%.3f").to_string()
        }
        chrono::LocalResult::None => "1970-01-01 00:00:00.000".into(),
    }
}

fn replay(args: &[String]) -> Result<ExitCode> {
    let flags = parse_flags(
        args,
        &["--pcap", "--rules", "--events", "--log", "--ndjson"],
        &["--no-reassembly"],
    )?;
    let pcap = flags
        .get("--pcap")
        .with_context(|| format!("--pcap is required\n{USAGE}"))?;
    let cfg = Config::from_env(&env, &rules_path(&flags))?;
    let matcher = Matcher::new(cfg.rules.clone(), cfg.decode_payloads)?;

    let (mut reader, link) = open_pcap(pcap)?;

    let mut events = open_out(flags.get("--events"))?;
    let mut log = open_out(flags.get("--log"))?;
    let mut ndjson = open_out(flags.get("--ndjson"))?;

    let (mut packets, mut payloads, mut alerts) = (0u64, 0u64, 0u64);
    let (mut busy, mut matching) = (Duration::ZERO, Duration::ZERO);
    let mut emit = |at: Duration, item: &Extracted, hits: &[usize], seconds: f64| -> Result<()> {
        let matched: Vec<&Rule> = hits.iter().map(|&i| &matcher.rules()[i]).collect();
        if let Some(out) = events.as_mut() {
            let event = EvalEvent {
                blockable: item.blockable,
                dst_port: item.dst_port,
                rules: matched.iter().map(|r| r.name.clone()).collect(),
                src_ip: item.src_ip.clone(),
                src_port: item.src_port,
            };
            serde_json::to_writer(&mut *out, &event)?;
            out.write_all(b"\n")?;
        }
        if matched.is_empty() {
            return Ok(());
        }
        alerts += 1;
        let (src, port) = (&item.src_ip, item.dst_port);
        if let Some(out) = log.as_mut() {
            let line = alert_line(&stamp(at), &matched, src, port, seconds);
            writeln!(out, "{line}")?;
        }
        if let Some(out) = ndjson.as_mut() {
            let text = Some(item.payload.as_str());
            let msg = siem_message(&matched, src, port, text, false, Some(seconds));
            serde_json::to_writer(&mut *out, &msg)?;
            out.write_all(b"\n")?;
        }
        Ok(())
    };

    let alone = flags.contains_key("--no-reassembly");
    let (mut shakes, mut insp) = (Handshakes::default(), Inspector::new(&matcher, CAPS));
    let (stats, zero) = (Stats::default(), Instant::now());
    let (mut first, mut last) = (None, Duration::ZERO);
    while let Some(packet) = reader.next_packet() {
        let packet =
            packet.with_context(|| format!("{pcap}: unreadable packet after {packets}"))?;
        packets += 1;
        last = packet.timestamp;
        // The capture's own clock, so that idle connections end as they did.
        let now = zero + last.saturating_sub(*first.get_or_insert(last));
        let t = Instant::now();
        let Ok(mut p) = parse(&packet.data, link) else {
            busy += t.elapsed();
            continue;
        };
        // Which host sent a frame is not known here, and nothing is blocked.
        let opening = shakes.note(&p, false).filter(|_| !alone);
        if alone {
            p.tcp = None;
        }
        let m = Instant::now();
        let mut finished = Vec::new();
        while insp.expire(now, &stats) {
            finished.extend(insp.finished(&matcher));
        }
        let f = insp.packet(&matcher, &p, opening, now, &stats);
        finished.extend(insp.finished(&matcher));
        let done = Instant::now();
        busy += done - t;
        if !p.payload.is_empty() {
            matching += done - m;
            payloads += 1;
            emit(last, &f.item_of(&p), &f.hits, (done - m).as_secs_f64())?;
        }
        for (key, f) in finished {
            emit(last, &f.item(&key), &f.hits, 0.0)?;
        }
    }
    while insp.expire(zero + last + CAPS.idle, &stats) {
        for (key, f) in insp.finished(&matcher) {
            emit(last, &f.item(&key), &f.hits, 0.0)?;
        }
    }
    for out in [&mut events, &mut log, &mut ndjson].into_iter().flatten() {
        out.flush()?;
    }
    eprintln!(
        "{}",
        json!({
            "engine": "ipsd",
            "packets": packets,
            "payloads": payloads,
            "alerts": alerts,
            "seconds": busy.as_secs_f64(),
            "match_seconds": matching.as_secs_f64(),
        })
    );
    Ok(ExitCode::SUCCESS)
}

/// The health file beside IPS_LOG_FILE. A login shell does not have the
/// service's environment, so where the service writes is tried as well.
fn status(args: &[String]) -> Result<ExitCode> {
    let flags = parse_flags(args, &["--file"], &[])?;
    let path = flags.get("--file").map(PathBuf::from).unwrap_or_else(|| {
        let service = health::file_for("/var/log/ipsd/ips_events.log");
        match env("IPS_LOG_FILE") {
            Some(log) => health::file_for(&log),
            None if service.exists() => service,
            None => health::file_for("ips_events.log"),
        }
    });
    let (text, code) = health::status(&path, Local::now().timestamp_millis());
    println!("{text}");
    Ok(ExitCode::from(code))
}

fn backend_from_env() -> Backend {
    Backend::from_config(
        &env("IPS_FIREWALL")
            .unwrap_or_else(|| "ipset".into())
            .trim()
            .to_lowercase(),
    )
}

/// Read every backend. None, after saying why: nothing could be read.
fn read_blocked(b: Backend) -> Option<firewall::Listing> {
    match firewall::list_blocked(b, &SystemRunner) {
        Ok(list) => {
            for u in &list.unread {
                eprintln!("warning: there may be more blocks; could not read {u}");
            }
            Some(list)
        }
        Err(e) => {
            eprintln!("error: {e}\n  reading firewall rules may need elevated privileges");
            None
        }
    }
}

fn list() -> Result<ExitCode> {
    let Some(list) = read_blocked(backend_from_env()) else {
        return Ok(ExitCode::from(2));
    };
    if !list.found.is_empty() {
        println!("{} address(es) blocked by this IPS:", list.found.len());
        list.found.iter().for_each(|a| println!("  {a}"));
    } else if list.unread.is_empty() {
        println!("nothing blocked by this IPS");
    }
    Ok(ExitCode::from(if list.unread.is_empty() { 0 } else { 1 }))
}

fn unblock(args: &[String]) -> Result<ExitCode> {
    let all = args.iter().any(|a| a == "--all");
    let dry = args.iter().any(|a| a == "--dry-run");
    let named: Vec<String> = args
        .iter()
        .filter(|a| !a.starts_with("--"))
        .cloned()
        .collect();
    if let Some(bad) = args
        .iter()
        .find(|a| a.starts_with("--") && *a != "--all" && *a != "--dry-run")
    {
        bail!("unknown argument {bad:?}\n{USAGE}");
    }
    if !all && named.is_empty() {
        bail!("give an address or --all\n{USAGE}");
    }
    let b = backend_from_env();
    let mut targets = named;
    let mut failed = 0;
    if all {
        let Some(list) = read_blocked(b) else {
            return Ok(ExitCode::from(2));
        };
        targets = list.found;
        failed = list.unread.len();
    }
    if targets.is_empty() && failed == 0 {
        println!("nothing to unblock");
        return Ok(ExitCode::SUCCESS);
    }
    if dry {
        for a in &targets {
            for cmd in firewall::unblock_commands(b, a) {
                println!("  {}", cmd.join(" "));
            }
        }
        return Ok(ExitCode::SUCCESS);
    }
    if all && b != Backend::Netsh {
        firewall::empty_sets(&SystemRunner);
        // The rest are rules, removed one by one. An address may have both.
        if let Ok(rest) = firewall::list_blocked(b, &SystemRunner) {
            let left: HashSet<&str> = rest.found.iter().map(|a| firewall::host(a)).collect();
            for a in targets.iter().filter(|a| !left.contains(firewall::host(a))) {
                println!("  unblocked {a}");
            }
            targets = rest.found;
        }
    }
    for a in &targets {
        match firewall::unblock(b, a, &SystemRunner) {
            Ok(true) => println!("  unblocked {a}"),
            Ok(false) => println!("  no rule for {a}"),
            Err(e) => {
                failed += 1;
                eprintln!("  failed to remove the rule for {e}");
            }
        }
    }
    Ok(ExitCode::from(if failed > 0 { 1 } else { 0 }))
}

#[cfg(not(feature = "live"))]
fn run(_args: &[String]) -> Result<ExitCode> {
    bail!("this ipsd was built without live capture; rebuild with: cargo build --release --features live")
}

#[cfg(feature = "live")]
fn run(args: &[String]) -> Result<ExitCode> {
    live::run(args)
}

mod demo;
#[cfg(feature = "live")]
mod live;

fn main() -> ExitCode {
    // Before anything runs a firewall tool (`run`, `list`, `unblock`): pass
    // the capabilities this process holds on to its children. See caps.rs.
    #[cfg(all(feature = "live", target_os = "linux"))]
    ips_core::caps::raise_ambient(&[ips_core::caps::CAP_NET_ADMIN, ips_core::caps::CAP_NET_RAW]);
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("replay") => replay(&args[1..]),
        Some("match") => match_payloads(&args[1..]),
        Some("demo") => demo::run(&args[1..]),
        Some("config") => config_dump(&args[1..]),
        Some("run") => run(&args[1..]),
        Some("status") => status(&args[1..]),
        Some("list") => list(),
        Some("unblock") => unblock(&args[1..]),
        Some("--version") => {
            let live = if cfg!(feature = "live") {
                "live capture"
            } else {
                "replay only"
            };
            println!("ipsd {} ({live})", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        Some("-h") | Some("--help") => {
            println!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        _ => {
            eprintln!("{USAGE}");
            Ok(ExitCode::from(2))
        }
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            // Not eprintln!: without a reader it panics, and exits with 101.
            let _ = writeln!(std::io::stderr(), "ipsd: {e:#}");
            ExitCode::from(1)
        }
    }
}

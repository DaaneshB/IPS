//! `ipsd run`: start, watch until something ends it, stop.
//!
//! * [`startup`] -- all that has to work first, and why ipsd refuses to start
//! * [`report`] -- what it reports about itself while it runs
//! * [`words`] -- the opening lines and the closing summary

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

mod report;
mod startup;
mod words;

use crate::{env, parse_flags, rules_path, USAGE};
use anyhow::{bail, Result};
use ips_core::capture::{self, Running, LOOPBACK};
use ips_core::config::Config;
use ips_core::sensor::Sensor;
use ips_core::siem::Siem;
use report::Reporter;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Exit code 0 stopped as asked, 1 a setting is wrong, 2 refused to start, 3 the capture failed.
pub fn run(args: &[String]) -> Result<ExitCode> {
    let flags = parse_flags(args, &["--rules", "--seconds"], &[])?;
    let seconds: Option<f64> = (flags.get("--seconds"))
        .map(|v| match v.parse::<f64>() {
            Ok(n) if n.is_finite() && n >= 0.0 => Ok(n),
            _ => bail!("--seconds needs a number\n{USAGE}"),
        })
        .transpose()?;
    let cfg = Config::from_env(&env, &rules_path(&flags))?;
    let interface = (cfg.interface_override.clone()).unwrap_or_else(|| LOOPBACK.into());

    let ready = match startup::prepare(&cfg, &interface) {
        Ok(ready) => ready,
        Err(why) => {
            complain!("Refusing to start.\n\n  {why}");
            return Ok(ExitCode::from(2));
        }
    };
    let siem = Siem::start(
        cfg.siem_emit,
        &cfg.siem_host,
        &cfg.siem_port,
        ready.siem_addrs.clone(),
        ready.logger.clone(),
    );
    words::opening(&cfg, &interface, &ready);

    let (workers, queue_max) = (cfg.num_workers as usize, cfg.queue_maxsize as usize);
    let mut sensor = Sensor::new(cfg, ready.blocker, siem, ready.logger)?;
    sensor.interface = interface;
    let sensor = Arc::new(sensor);
    let mut reporter = Reporter::new(&sensor);
    let mut running = capture::start(ready.capture, sensor.clone(), workers, queue_max);
    let interrupted = stop_on_signal(&running);

    reporter.report(&sensor, sensor.stats.snapshot(), false);
    let failure = wait_for_the_end(&mut running, &sensor, &mut reporter, seconds);
    if interrupted.load(Ordering::SeqCst) {
        say!();
        sensor.logger.info("Interrupt received, stopping capture");
    }

    let died = running.shutdown(Duration::from_secs(2));
    let failure = failure.or(died);
    if let Some(blocker) = &sensor.blocker {
        blocker.stop(Duration::from_secs(1));
    }
    if let Some(siem) = &sensor.siem {
        siem.stop(Duration::from_secs(2));
    }
    let st = reporter.finish(&sensor, failure.as_deref());
    words::summary(&sensor, &st);

    let interface = &sensor.interface;
    if let Some(f) = failure {
        complain!("\nCAPTURE FAILED -- {f}\n\n  Interface: {interface:?}");
        return Ok(ExitCode::from(3));
    }
    if st.captured == 0 && !interrupted.load(Ordering::SeqCst) {
        complain!(
            "\nWARNING: capture ran for {:.1}s and inspected no packets.\n  Interface: {interface:?}\n\
             Most likely the filter excludes everything on this link, the traffic never crosses\n\
             this interface, or the process lacks capture privileges.",
            reporter.elapsed().as_secs_f64()
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// Ctrl+C, or SIGTERM from systemd or docker. True once one arrived.
fn stop_on_signal(running: &Running) -> Arc<AtomicBool> {
    let interrupted = Arc::new(AtomicBool::new(false));
    let (stop, seen) = (running.stop.clone(), interrupted.clone());
    let _ = ctrlc::set_handler(move || {
        seen.store(true, Ordering::SeqCst);
        stop.store(true, Ordering::SeqCst);
    });
    interrupted
}

/// Until a signal, the end of `--seconds`, or a thread that died: then why.
fn wait_for_the_end(
    running: &mut Running,
    sensor: &Sensor,
    reporter: &mut Reporter,
    seconds: Option<f64>,
) -> Option<String> {
    while !running.stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
        if let Some(f) = running.failure() {
            return Some(f);
        }
        if let Some(s) = seconds.filter(|s| reporter.elapsed().as_secs_f64() >= *s) {
            let line = format!("Capture timeout of {s}s reached");
            sensor.logger.info(&line);
            break;
        }
        reporter.tick(sensor);
    }
    None
}

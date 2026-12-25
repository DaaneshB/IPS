//! What ipsd says about itself while it runs: packets it lost, a heartbeat,
//! and once a minute the health line.

use ips_core::health::{self, Health};
use ips_core::logger::{Fields, Logger};
use ips_core::sensor::Sensor;
use ips_core::stats::Snapshot;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// How often lost packets are reported, when there are any.
const LOSS_INTERVAL: Duration = Duration::from_secs(5);

/// Something to do every so often. After a stall it is done once, not once
/// for every time that was missed.
struct Timer {
    next: Instant,
    every: Duration,
}

impl Timer {
    fn new(every: Duration) -> Timer {
        let next = Instant::now() + every;
        Timer { next, every }
    }

    fn due(&mut self, now: Instant) -> bool {
        if now < self.next {
            return false;
        }
        self.next += self.every;
        if self.next < now {
            self.next = now + self.every;
        }
        true
    }
}

pub struct Reporter {
    started: Instant,
    flush: Timer,
    loss: Timer,
    health: Timer,
    /// None: IPS_HEARTBEAT_SECONDS=0.
    beat: Option<Timer>,
    /// Packets captured at the last heartbeat.
    beat_captured: u64,
    /// The counts that the last warning of lost packets was about.
    warned: Snapshot,
    /// The last report, and the failed firewall checks counted by then.
    last: Health,
    last_unchecked: u64,
    file: PathBuf,
    save_failed: bool,
}

impl Reporter {
    pub fn new(sensor: &Sensor) -> Reporter {
        let cfg = &sensor.cfg;
        let beat = Duration::from_secs_f64(cfg.heartbeat_seconds);
        Reporter {
            started: Instant::now(),
            flush: Timer::new(Duration::from_secs(1)),
            loss: Timer::new(LOSS_INTERVAL),
            health: Timer::new(health::EVERY),
            beat: (!beat.is_zero()).then(|| Timer::new(beat)),
            beat_captured: 0,
            warned: Snapshot::default(),
            last: Health {
                mode: cfg.mode.clone(),
                interface: sensor.interface.clone(),
                rules: cfg.rules.len(),
                rules_hash: health::hash(&serde_json::to_vec(&cfg.rules).unwrap_or_default()),
                ..Health::default()
            },
            last_unchecked: 0,
            file: health::file_for(&cfg.log_file),
            save_failed: false,
        }
    }

    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    /// Called about ten times a second.
    pub fn tick(&mut self, sensor: &Sensor) {
        let now = Instant::now();
        if self.flush.due(now) {
            sensor.flush_alerts(false);
        }
        if self.loss.due(now) {
            self.warn_lost(&sensor.logger, sensor.stats.snapshot());
        }
        if self.health.due(now) {
            self.report(sensor, sensor.stats.snapshot(), false);
        }
        if self.beat.as_mut().is_some_and(|beat| beat.due(now)) {
            self.heartbeat(sensor);
        }
    }

    /// The last word, once nothing is captured any more.
    pub fn finish(&mut self, sensor: &Sensor, failure: Option<&str>) -> Snapshot {
        sensor.flush_alerts(true);
        let mut st = sensor.stats.snapshot();
        // Nobody will look at what is still waiting.
        st.queue_dropped += std::mem::take(&mut st.queued);
        self.warn_lost(&sensor.logger, st);
        if let Some(f) = failure {
            let line = format!("ipsd is stopping: {f}");
            sensor.logger.event("ERROR", &line, Fields::default());
        }
        self.report(sensor, st, true);
        st
    }

    /// One line when packets went by without being inspected. The SIEM counts
    /// these as the sensor dropping packets, so the first words are fixed.
    fn warn_lost(&mut self, logger: &Logger, st: Snapshot) {
        let lost = st.lost().saturating_sub(self.warned.lost());
        if lost > 0 {
            let msg = format!(
                "NOT INSPECTED: {lost} packet(s) (since the start: kernel {}, queue {}, panics {})",
                st.kernel_dropped, st.queue_dropped, st.panics
            );
            logger.event("WARNING", &msg, Fields::default());
        }
        self.warned = st;
    }

    fn heartbeat(&mut self, sensor: &Sensor) {
        let st = sensor.stats.snapshot();
        let new = st.captured - self.beat_captured;
        let rate = new as f64 / sensor.cfg.heartbeat_seconds;
        self.beat_captured = st.captured;
        let nothing = match st.captured {
            0 => " -- nothing seen yet",
            _ => "",
        };
        sensor.logger.info(&format!(
            "sniffing -- {} captured, {} inspected, {rate:.0}/s{nothing}",
            st.captured, st.inspected
        ));
    }

    /// The health line and file: totals, and what is new since the last one.
    pub fn report(&mut self, sensor: &Sensor, packets: Snapshot, stopped: bool) {
        let count = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let mut h = Health {
            time_ms: chrono::Local::now().timestamp_millis(),
            uptime_s: self.started.elapsed().as_secs(),
            packets,
            lost_now: packets.lost().saturating_sub(self.last.packets.lost()),
            log_lines_lost: count(&sensor.logger.lost),
            siem_dropped: sensor.siem.as_ref().map_or(0, |s| count(&s.dropped)),
            stopped,
            ..self.last.clone()
        };
        h.log_lines_lost_now = h.log_lines_lost.saturating_sub(self.last.log_lines_lost);
        {
            let gate = sensor.gate.lock().unwrap_or_else(|e| e.into_inner());
            h.alerts_written = gate.written;
            h.alert_repeat_lines = gate.repeat_lines;
            h.alerts_folded = gate.folded;
            h.alerts_untold = gate.untold;
            h.alerts_untold_now = gate.untold.saturating_sub(self.last.alerts_untold);
        }
        if let Some(core) = sensor.blocker.as_ref().map(|b| &b.core) {
            h.blocked = core.blocked_now();
            h.blocks_refused = count(&core.refused);
            h.blocks_failed = count(&core.failed);
            h.blocks_failed_now = h.blocks_failed.saturating_sub(self.last.blocks_failed);
            let unchecked = count(&core.unchecked);
            h.firewall_unchecked_now = unchecked.saturating_sub(self.last_unchecked);
            self.last_unchecked = unchecked;
        }
        let level = if h.problems().is_empty() {
            "INFO"
        } else {
            "WARNING"
        };
        sensor.logger.event(level, &h.message(), Fields::default());
        let saved = h.save(&self.file);
        self.last = h;
        // Said once, not every minute.
        let failed_before = std::mem::replace(&mut self.save_failed, saved.is_err());
        if let (Err(e), false) = (saved, failed_before) {
            let why = format!("Cannot write {}: {e}", self.file.display());
            sensor.logger.event("ERROR", &why, Fields::default());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ips_core::blocker::{Blocker, Core, Settings};
    use ips_core::config::Config;
    use ips_core::tool::{Output, Runner};
    use std::sync::Arc;

    struct NoTools;
    impl Runner for NoTools {
        fn feed(&self, _: &[String], script: &str, _: Duration) -> std::io::Result<Output> {
            let stdout = if script.is_empty() { "{}" } else { "" }.into();
            Ok(Output {
                stdout,
                ..Output::default()
            })
        }
    }

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A blocking sensor without a capture, and what it wrote.
    fn sensor(name: &str) -> (Sensor, impl Fn() -> String) {
        let dir = std::env::temp_dir().join(format!("ipsd-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = Dir(dir);
        let log = dir.0.join("log").display().to_string();
        let env = |name: &str| (name == "IPS_LOG_FILE").then(|| log.clone());
        let rules = concat!(env!("CARGO_MANIFEST_DIR"), "/../Configurations/rules.json");
        let cfg = Config::from_env(&env, rules.as_ref()).unwrap();
        let logger = Arc::new(Logger::new(Some(log.clone()), false));
        let settings = Settings {
            ask_conntrack: false,
            timeout: Duration::from_secs(60),
            max: 10,
            allowed: vec![],
        };
        let core = Core::open(settings, Arc::new(NoTools), logger.clone()).unwrap();
        let sensor = Sensor::new(cfg, Some(Blocker::start(core)), None, logger).unwrap();
        (sensor, move || {
            std::fs::read_to_string(dir.0.join("log")).unwrap()
        })
    }

    #[test]
    fn the_health_line_names_only_what_is_new() {
        let (s, log) = sensor("health");
        let mut r = Reporter::new(&s);
        let core = &s.blocker.as_ref().unwrap().core;
        core.failed.store(2, Ordering::Relaxed);
        core.unchecked.store(3, Ordering::Relaxed);
        s.logger.lost.store(4, Ordering::Relaxed);
        s.gate.lock().unwrap().untold = 5;
        let lost = Snapshot {
            queue_dropped: 6,
            ..Snapshot::default()
        };
        r.report(&s, lost, false);
        assert_eq!(r.last.problems().len(), 5, "{:?}", r.last);
        r.report(&s, lost, false);
        assert_eq!(r.last.problems(), Vec::<String>::new());
        assert_eq!((r.last.blocks_failed, r.last.log_lines_lost), (2, 4));
        let log = log();
        assert_eq!(log.matches("[WARNING] Health: ").count(), 1, "{log}");
        assert_eq!(log.matches("[INFO] Health: ok").count(), 1, "{log}");
    }

    #[test]
    fn each_thing_is_said_when_its_time_comes_and_not_before() {
        let (s, log) = sensor("tick");
        let mut r = Reporter::new(&s);
        r.tick(&s);
        assert!(!log().contains("sniffing") && !log().contains("Health"));
        let now = Instant::now();
        (r.loss.next, r.health.next) = (now, now);
        r.beat.as_mut().unwrap().next = now;
        s.stats.queue_dropped.store(7, Ordering::Relaxed);
        r.tick(&s);
        r.tick(&s);
        r.warn_lost(&s.logger, s.stats.snapshot());
        let log = log();
        for line in [
            "NOT INSPECTED: 7 packet(s)",
            "sniffing -- 0 captured",
            "Health: 7 packet(s)",
        ] {
            assert_eq!(log.matches(line).count(), 1, "{line}: {log}");
        }
    }

    #[test]
    fn a_health_file_that_cannot_be_written_is_said_once() {
        let (s, log) = sensor("file");
        let mut r = Reporter::new(&s);
        r.file = "/no/such/directory/x".into();
        r.report(&s, Snapshot::default(), false);
        r.report(&s, Snapshot::default(), false);
        assert_eq!(log().matches("Cannot write /no/such").count(), 1);
    }

    #[test]
    fn a_stall_is_made_up_for_once() {
        let start = Instant::now();
        let second = Duration::from_secs(1);
        let mut t = Timer {
            next: start + second,
            every: second,
        };
        assert!(!t.due(start));
        assert!(t.due(start + second));
        assert!(!t.due(start + second));
        assert!(t.due(start + 60 * second));
        assert!(!t.due(start + 60 * second));
        assert!(t.due(start + 61 * second));
    }
}

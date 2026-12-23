//! One inspected packet, start to finish: match, ALERT line, allowlist,
//! block decision, SIEM message. A port of `sniffer._process_packet`, with
//! the same rules:
//!
//! * every matching rule is reported, but a packet is one event: one ALERT
//!   line, one SIEM detection, one tick of the threshold;
//! * an allowlisted source is still logged and emitted, never blocked or
//!   counted;
//! * a block needs block mode, a proven source (TCP ACK without SYN), at
//!   least one rule whose action is block, and the threshold -- in that
//!   order, so alert-only rules and unproven sources never advance it.

use crate::blocker::Blocker;
use crate::config::Config;
use crate::events::{alert_line, siem_message};
use crate::logger::{timestamp, Logger};
use crate::matcher::Matcher;
use crate::packet::Extracted;
use crate::siem::Siem;
use crate::threshold::{ThresholdTracker, MAX_TRACKED};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Throughput and detection-latency counters (`PerformanceMetrics`).
pub struct Metrics {
    inner: Mutex<MetricsState>,
}

struct MetricsState {
    packets: u64,
    detection_times: VecDeque<f64>,
    pps: f64,
    window_start: Instant,
    window_packets: u64,
}

pub const METRICS_WINDOW: usize = 1000;
const RATE_INTERVAL: f64 = 1.0;

#[derive(Debug, Clone, serde::Serialize)]
pub struct MetricsStats {
    pub packets_processed: u64,
    pub packets_per_second: f64,
    pub avg_detection_time_ms: f64,
}

impl Default for Metrics {
    fn default() -> Self {
        Metrics {
            inner: Mutex::new(MetricsState {
                packets: 0,
                detection_times: VecDeque::with_capacity(METRICS_WINDOW),
                pps: 0.0,
                window_start: Instant::now(),
                window_packets: 0,
            }),
        }
    }
}

impl MetricsState {
    fn roll(&mut self) {
        let elapsed = self.window_start.elapsed().as_secs_f64();
        if elapsed >= RATE_INTERVAL {
            self.pps = self.window_packets as f64 / elapsed;
            self.window_start = Instant::now();
            self.window_packets = 0;
        }
    }
}

impl Metrics {
    pub fn record(&self, detection_time: f64) {
        let mut m = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        m.packets += 1;
        m.window_packets += 1;
        if detection_time > 0.0 {
            if m.detection_times.len() == METRICS_WINDOW {
                m.detection_times.pop_front();
            }
            m.detection_times.push_back(detection_time);
        }
        m.roll();
    }

    pub fn stats(&self) -> MetricsStats {
        let mut m = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        m.roll();
        let avg = if m.detection_times.is_empty() {
            0.0
        } else {
            m.detection_times.iter().sum::<f64>() / m.detection_times.len() as f64
        };
        MetricsStats {
            packets_processed: m.packets,
            packets_per_second: (m.pps * 100.0).round() / 100.0,
            avg_detection_time_ms: (avg * 1000.0 * 1000.0).round() / 1000.0,
        }
    }
}

/// What happened to one packet, for tests and the replay summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub rules: Vec<String>,
    pub allowlisted: bool,
    pub blocked: bool,
}

pub struct Sensor {
    pub cfg: Config,
    pub matcher: Matcher,
    pub threshold: ThresholdTracker,
    pub blocker: Option<Blocker>,
    pub siem: Option<Siem>,
    pub logger: Arc<Logger>,
    pub metrics: Metrics,
}

impl Sensor {
    pub fn new(
        cfg: Config,
        blocker: Option<Blocker>,
        siem: Option<Siem>,
        logger: Arc<Logger>,
    ) -> anyhow::Result<Self> {
        let matcher = Matcher::new(cfg.rules.clone(), cfg.decode_payloads)?;
        let threshold = ThresholdTracker::new(
            cfg.threshold_count as usize,
            cfg.threshold_window_seconds as f64,
            MAX_TRACKED,
        );
        Ok(Sensor {
            cfg,
            matcher,
            threshold,
            blocker,
            siem,
            logger,
            metrics: Metrics::default(),
        })
    }

    pub fn process(&self, item: &Extracted) -> Outcome {
        let start = Instant::now();
        let matched = self.matcher.find_all(&item.payload, item.dst_port);
        let seconds = start.elapsed().as_secs_f64();
        self.metrics.record(seconds);
        let rules: Vec<String> = matched.iter().map(|r| r.name.clone()).collect();
        if matched.is_empty() {
            return Outcome {
                rules,
                allowlisted: false,
                blocked: false,
            };
        }
        self.logger.line(&alert_line(
            &timestamp(),
            &matched,
            &item.src_ip,
            item.dst_port,
            seconds,
        ));

        let emit = |blocked: bool| {
            if let Some(siem) = &self.siem {
                siem.emit(siem_message(
                    &matched,
                    &item.src_ip,
                    item.dst_port,
                    Some(&item.payload),
                    blocked,
                    Some(seconds),
                ));
            }
        };

        if self.cfg.is_allowed(&item.src_ip) {
            // Still emitted: an allowlisted source must not look like a
            // detection gap when reviewing SIEM coverage.
            emit(false);
            return Outcome {
                rules,
                allowlisted: true,
                blocked: false,
            };
        }

        // Evaluated once: should_block advances the window.
        let will_block = self.cfg.mode == "block"
            && item.blockable
            && matched.iter().any(|r| r.may_block())
            && self.threshold.should_block(&item.src_ip);
        if will_block {
            if let Some(b) = &self.blocker {
                b.block(
                    &item.src_ip,
                    &matched[0].name,
                    item.dst_port,
                    seconds,
                    Some(item.src_port),
                );
            }
        }
        // The block *decision*: the firewall result arrives later, and a
        // failure is logged as ERROR by the blocker.
        emit(will_block);
        Outcome {
            rules,
            allowlisted: false,
            blocked: will_block,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocker::tests::Fake;
    use crate::blocker::Core;
    use crate::firewall::Backend;
    use std::path::Path;
    use std::time::Duration;

    fn sensor(
        env: &[(&str, &str)],
        answers: Vec<(&'static str, i32, &'static str)>,
    ) -> (Sensor, Arc<Fake>) {
        let map: std::collections::HashMap<String, String> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let get = move |k: &str| map.get(k).cloned();
        let rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../Configurations/rules.json");
        let cfg = Config::from_env(&get, &rules).unwrap();
        let fake = Arc::new(Fake {
            calls: Mutex::new(vec![]),
            answers,
        });
        let logger = Arc::new(Logger::new(None, false));
        let core = Core::new(
            Backend::Iptables,
            "off",
            60,
            100,
            fake.clone(),
            logger.clone(),
        );
        (
            Sensor::new(cfg, Some(Blocker::start(core)), None, logger).unwrap(),
            fake,
        )
    }

    fn pkt(ip: &str, payload: &str, blockable: bool) -> Extracted {
        Extracted {
            payload: payload.into(),
            src_ip: ip.into(),
            src_port: 40000,
            dst_port: 80,
            blockable,
        }
    }

    const SQLI: &str = "GET /?q=1 union select 1 HTTP/1.1";
    const FW: fn() -> Vec<(&'static str, i32, &'static str)> =
        || vec![("iptables -C", 1, ""), ("iptables -I", 0, "")];

    fn installs(f: &Fake) -> usize {
        f.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains(" -I "))
            .count()
    }

    #[test]
    fn blocks_on_the_fifth_proven_hit_in_block_mode() {
        let (s, f) = sensor(&[("IPS_MODE", "block")], FW());
        for i in 0..4 {
            assert!(
                !s.process(&pkt("203.0.113.9", SQLI, true)).blocked,
                "hit {i}"
            );
        }
        assert!(s.process(&pkt("203.0.113.9", SQLI, true)).blocked);
        s.blocker.as_ref().unwrap().flush(Duration::from_secs(2));
        assert_eq!(installs(&f), 1);
    }

    #[test]
    fn alert_mode_unproven_sources_and_allowlist_never_block() {
        let (s, f) = sensor(&[("IPS_MODE", "alert")], FW());
        for _ in 0..10 {
            assert!(!s.process(&pkt("203.0.113.9", SQLI, true)).blocked);
        }
        let (s, _) = sensor(&[("IPS_MODE", "block")], FW());
        for _ in 0..10 {
            assert!(!s.process(&pkt("203.0.113.9", SQLI, false)).blocked);
        }
        assert!(
            !s.threshold.is_tracked("203.0.113.9"),
            "unproven hits must not count"
        );
        let (s, _) = sensor(
            &[("IPS_MODE", "block"), ("IPS_ALLOWED_IPS", "203.0.113.0/24")],
            FW(),
        );
        for _ in 0..10 {
            let o = s.process(&pkt("203.0.113.9", SQLI, true));
            assert!(o.allowlisted && !o.blocked && !o.rules.is_empty());
        }
        assert_eq!(installs(&f), 0);
    }

    #[test]
    fn alert_only_rules_never_block_or_count() {
        let (s, _) = sensor(&[("IPS_MODE", "block")], FW());
        // A rule compiled from an experimental Sigma rule has action "alert".
        let alert_only = s
            .matcher
            .rules()
            .iter()
            .find(|r| !r.may_block())
            .expect("an alert-only rule");
        let payload = format!("GET /?{} HTTP/1.1", alert_only.pattern);
        let item = Extracted {
            dst_port: alert_only.ports[0],
            ..pkt("203.0.113.9", &payload, true)
        };
        let o = s.process(&item);
        let only_alert = o.rules.iter().all(|n| {
            s.matcher
                .rules()
                .iter()
                .any(|r| &r.name == n && !r.may_block())
        });
        assert!(
            only_alert,
            "the probe payload also hit a blocking rule: {:?}",
            o.rules
        );
        for _ in 0..10 {
            assert!(!s.process(&item).blocked);
        }
        assert!(
            !s.threshold.is_tracked("203.0.113.9"),
            "alert-only hits must not count"
        );
    }
}

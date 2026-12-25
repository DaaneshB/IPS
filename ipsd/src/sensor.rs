//! One inspected packet, start to finish: match (`inspect`), ALERT line, allowlist,
//! block decision, SIEM message. The rules:
//!
//! * every matching rule is reported, but a packet is one event: one ALERT
//!   line, one SIEM detection, one tick of the threshold;
//! * an allowlisted source is still logged and emitted, never blocked or
//!   counted;
//! * repeats of one ALERT are folded into one line a minute (`alertgate`);
//!   the threshold and the SIEM socket still get every hit;
//! * a block needs block mode, TCP with ACK and without SYN, at
//!   least one rule whose action is block, and the threshold -- in that
//!   order, so alert-only rules and other packets never advance it.

use crate::alertgate::{AlertGate, Trust};
use crate::blocker::{Blocker, Request};
use crate::config::Config;
use crate::decide::{decide, Decision};
use crate::events::{alert_line, repeat_line, siem_message};
use crate::flows::Opening;
use crate::inspect::{Finding, Inspector};
use crate::logger::{timestamp, Logger};
use crate::matcher::Matcher;
use crate::packet::{Extracted, Packet};
use crate::rules::Rule;
use crate::siem::Siem;
use crate::stats::{add, Stats};
use crate::threshold::{ThresholdTracker, MAX_TRACKED};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Instant;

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
    pub gate: Mutex<AlertGate>,
    pub stats: Stats,
    /// What is captured from.
    pub interface: String,
    /// Once others could send through the interface, no proof counts again.
    pub unsure: AtomicBool,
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
            gate: Mutex::new(AlertGate::new(Instant::now())),
            stats: Stats::default(),
            interface: "lo".into(),
            unsure: AtomicBool::new(false),
        })
    }

    /// The hot path. A bare ACK is only shown to the connection table.
    pub fn inspect(&self, p: &Packet<'_>, opening: Option<Opening>, insp: &mut Inspector) {
        let start = Instant::now();
        let f = insp.packet(&self.matcher, p, opening, start, &self.stats);
        let took = start.elapsed();
        if !f.hits.is_empty() {
            self.respond(&f.item_of(p), &f, took.as_secs_f64());
        }
        self.respond_finished(insp);
        // Last, so a packet whose response panics is a panic and nothing else.
        if p.payload.is_empty() {
            return add(&self.stats.empty);
        }
        self.stats
            .detect_ns
            .fetch_add(took.as_nanos() as u64, Relaxed);
        add(&self.stats.inspected);
    }

    /// About once a second: connections that have gone quiet.
    pub fn expire(&self, insp: &mut Inspector, now: Instant) {
        while insp.expire(now, &self.stats) {
            self.respond_finished(insp);
        }
    }

    /// Asked again for each block: a connection may have been proven just
    /// before the interface got guests.
    fn link_is_sure(&self) -> bool {
        let on = &self.interface;
        if on != "lo" && !crate::origin::only_we_send(on) {
            self.unsure.store(true, Relaxed);
        }
        !self.unsure.load(Relaxed)
    }

    fn respond_finished(&self, insp: &mut Inspector) {
        for (key, f) in insp.finished(&self.matcher) {
            self.respond(&f.item(&key), &f, 0.0);
        }
    }

    #[cfg(test)]
    fn process(&self, item: &Extracted) -> Outcome {
        let mut sc = crate::matcher::Scratch::default();
        self.matcher
            .scan(item.payload.as_bytes(), item.dst_port, &mut sc);
        let hits: Vec<usize> = sc.found.iter().map(|&(_, _, i)| i).collect();
        let f = Finding {
            hits,
            ..Default::default()
        };
        self.respond(item, &f, 0.0)
    }

    /// A match, once found: ALERT line, allowlist, block decision, SIEM.
    fn respond(&self, item: &Extracted, f: &Finding, seconds: f64) -> Outcome {
        let hits = &f.hits[..];
        let matched: Vec<&Rule> = hits.iter().map(|&i| &self.matcher.rules()[i]).collect();
        let rules: Vec<String> = matched.iter().map(|r| r.name.clone()).collect();
        let write = self.gate.lock().unwrap_or_else(|e| e.into_inner()).check(
            &item.src_ip,
            item.dst_port,
            hits,
            match (item.blockable, f.proven) {
                (true, true) => Trust::Handshake,
                (true, false) => Trust::Ack,
                (false, _) => Trust::None,
            },
            Instant::now(),
        );
        if write {
            self.logger.alert(alert_line(
                &timestamp(),
                &matched,
                &item.src_ip,
                item.dst_port,
                seconds,
            ));
        }

        let decision = decide(
            self.cfg.mode == "block",
            self.cfg.is_allowed(&item.src_ip),
            item.blockable,
            matched.iter().any(|r| r.may_block()),
        );
        // Evaluated once: should_block advances the window.
        let blocked = decision == Decision::Count && {
            let reached = self.threshold.should_block(&item.src_ip);
            // It got there before, and the firewall did not take it.
            let owed = (self.blocker.as_ref()).is_some_and(|b| b.core.take_owed(&item.src_ip));
            reached || owed
        };
        if let Some(b) = self.blocker.as_ref().filter(|_| blocked) {
            b.block(Request {
                ip: item.src_ip.clone(),
                attack: matched[0].name.clone(),
                port: item.dst_port,
                response_time: seconds,
                dst: item.dst_ip.clone(),
                src_port: item.src_port,
                proven: f.proven && !b.core.is_blocked(&item.src_ip) && self.link_is_sure(),
                asked: Instant::now(),
            });
        }
        // `blocked` is the decision: the firewall's answer comes later, and
        // a failure is logged as ERROR by the blocker. An allowlisted source
        // is still sent, or it would look like a gap in detection.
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
        Outcome {
            rules,
            allowlisted: decision == Decision::Allowlisted,
            blocked,
        }
    }

    /// Write the lines for folded alerts that are due; all of them at the end.
    pub fn flush_alerts(&self, all: bool) {
        let due = self
            .gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .flush(Instant::now(), all);
        for r in due {
            let rules: Vec<&Rule> = r.rules.iter().map(|&i| &self.matcher.rules()[i]).collect();
            self.logger.alert(repeat_line(
                &timestamp(),
                &rules,
                &r.src,
                r.port,
                r.count,
                r.mixed,
            ));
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
            dst_ip: "192.0.2.1".into(),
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
    fn a_packet_that_trips_several_rules_counts_once() {
        let (s, _) = sensor(&[("IPS_MODE", "block")], FW());
        let both = pkt(
            "203.0.113.9",
            "GET /?q=1 union select 1&r=<script> HTTP/1.1",
            true,
        );
        for i in 1..=5 {
            assert_eq!(s.process(&both).blocked, i == 5, "detection {i}");
        }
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
    fn a_block_that_failed_is_tried_again_on_a_later_hit() {
        let (s, f) = sensor(&[("IPS_MODE", "block")], vec![("iptables", 1, "")]);
        let hit = || s.process(&pkt("203.0.113.9", SQLI, true)).blocked;
        assert_eq!((0..5).filter(|_| hit()).count(), 1);
        s.blocker.as_ref().unwrap().flush(Duration::from_secs(2));
        assert!(!hit(), "not for every packet");
        std::thread::sleep(Duration::from_millis(2100));
        assert!(hit(), "the next hit, not five more");
        s.blocker.as_ref().unwrap().flush(Duration::from_secs(2));
        assert_eq!(installs(&f), 2);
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

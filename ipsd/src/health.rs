//! The health line: once a minute, what the sensor is doing and what it
//! missed. The SIEM collects ips_events.log, so this is a line in that file;
//! the same facts go to `<log file>.health` for `ipsd status`, which has to
//! work in the minutes after logrotate has started an empty log.

use crate::stats::Snapshot;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const EVERY: Duration = Duration::from_secs(60);
/// Three missed lines.
pub const STALE_AFTER_MS: i64 = 180_000;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)] // the file may be an older version's
pub struct Health {
    pub time_ms: i64,
    pub uptime_s: u64,
    pub mode: String,
    pub interface: String,
    pub rules: usize,
    /// First 16 hex digits of a hash of the rules in use.
    pub rules_hash: String,
    pub packets: Snapshot,
    /// Lost since the last health line, not since the start.
    pub lost_now: u64,
    pub alerts_written: u64,
    pub alert_repeat_lines: u64,
    pub alerts_folded: u64,
    pub alerts_untold: u64,
    pub alerts_untold_now: u64,
    pub log_lines_lost: u64,
    pub log_lines_lost_now: u64,
    pub siem_dropped: u64,
    pub blocked: usize,
    /// Not blocked: no completed connection, or the firewall did not take it.
    pub blocks_refused: u64,
    pub blocks_failed: u64,
    pub blocks_failed_now: u64,
    pub firewall_unchecked_now: u64,
    pub stopped: bool,
}

impl Health {
    /// What went missing since the last health line. SIEM drops are not in
    /// it: the collector is optional, and the log has those alerts.
    pub fn problems(&self) -> Vec<String> {
        let mut p = Vec::new();
        if self.lost_now > 0 {
            p.push(format!("{} packet(s) not inspected", self.lost_now));
        }
        if self.log_lines_lost_now > 0 {
            p.push(format!(
                "{} log line(s) not written",
                self.log_lines_lost_now
            ));
        }
        if self.alerts_untold_now > 0 {
            p.push(format!(
                "{} alert(s) over the limit and not in the log",
                self.alerts_untold_now
            ));
        }
        if self.blocks_failed_now > 0 {
            p.push(format!("{} block(s) failed", self.blocks_failed_now));
        }
        if self.firewall_unchecked_now > 0 {
            p.push(format!(
                "{} check(s) of the firewall failed",
                self.firewall_unchecked_now
            ));
        }
        p
    }

    /// The text after `Health: `. No " | ": that separates the log's fields.
    pub fn message(&self) -> String {
        let (p, problems) = (&self.packets, self.problems());
        let state = if problems.is_empty() {
            "ok".into()
        } else {
            problems.join(", ")
        };
        format!(
            "Health: {state}; mode {} on {}; rules {} ({}); captured {}, inspected {}, empty {}, \
             other {}, waiting {}; not inspected: kernel {}, queue {}, panics {}, fragments {}, \
             unparsed {}; connections {}, evicted {}, encrypted {}, gaps {}, tables lost {}; alerts written {}, folded {} into {} lines, untold {}; log lines lost {}; SIEM dropped {}; \
             blocked {}, refused {}, failed {}; up {}s",
            self.mode,
            self.interface,
            self.rules,
            self.rules_hash,
            p.captured,
            p.inspected,
            p.empty,
            p.other,
            p.queued,
            p.kernel_dropped,
            p.queue_dropped,
            p.panics,
            p.fragments,
            p.unparsed,
            p.flows,
            p.flows_evicted,
            p.flows_encrypted,
            p.flow_gaps,
            p.flow_resets,
            self.alerts_written,
            self.alerts_folded,
            self.alert_repeat_lines,
            self.alerts_untold,
            self.log_lines_lost,
            self.siem_dropped,
            self.blocked,
            self.blocks_refused,
            self.blocks_failed,
            self.uptime_s,
        )
    }

    /// Written beside and renamed, so a reader never sees half a file.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let new = PathBuf::from(format!("{}.new", path.display()));
        let mut f = File::create(&new)?;
        f.write_all(&serde_json::to_vec(self)?)?;
        drop(f);
        std::fs::rename(new, path)
    }
}

pub fn file_for(log_file: &str) -> PathBuf {
    PathBuf::from(format!("{log_file}.health"))
}

/// FNV-1a: tells two rule sets apart, and is the same on every machine and
/// Rust version. Not a signature.
pub fn hash(bytes: &[u8]) -> String {
    let h = bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3)
    });
    format!("{h:016x}")
}

/// What `ipsd status` prints, and its exit code: 0 working, 1 working but
/// losing packets, log lines, alerts or blocks or unable to check the
/// firewall, 2 stopped, silent or never started. Only 2 is a reason to restart it.
pub fn status(path: &Path, now_ms: i64) -> (String, u8) {
    let health = match read(path) {
        Ok(h) => h,
        Err(e) => return (format!("no health from ipsd: {}: {e}", path.display()), 2),
    };
    let age = now_ms - health.time_ms;
    // A sensor that has been taken over writes this file: print no control
    // characters from it to a terminal.
    let text: String = health
        .message()
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if health.stopped {
        return (format!("ipsd was stopped {}s ago\n{text}", age / 1000), 2);
    }
    // Far in the future is as wrong as old: a clock was stepped.
    if age.abs() > STALE_AFTER_MS {
        return (
            format!("ipsd is silent: last health {}s ago\n{text}", age / 1000),
            2,
        );
    }
    (text, u8::from(!health.problems().is_empty()))
}

fn read(path: &Path) -> std::io::Result<Health> {
    // Not through a link, and not a pipe that would hang a root health check.
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut text = String::new();
    File::open(path)?.take(65_536).read_to_string(&mut text)?;
    serde_json::from_str(&text).map_err(std::io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_losing_stale_stopped_missing_broken() {
        let dir = std::env::temp_dir().join(format!("ipsd-health-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = file_for(dir.join("ips.log").to_str().unwrap());
        assert_eq!(status(&path, 0).1, 2, "missing");
        let ok = Health {
            time_ms: 1_000_000,
            interface: "eth0\u{1b}[2J".into(),
            ..Default::default()
        };
        ok.save(&path).unwrap();
        let (text, code) = status(&path, 1_060_000);
        assert_eq!(code, 0, "{text}");
        assert!(!text.contains('\u{1b}'));
        assert_eq!(status(&path, 1_000_000 + STALE_AFTER_MS + 1).1, 2, "stale");
        assert_eq!(
            status(&path, 1_000_000 - STALE_AFTER_MS - 1).1,
            2,
            "from the future"
        );
        Health {
            lost_now: 3,
            ..ok.clone()
        }
        .save(&path)
        .unwrap();
        assert_eq!(status(&path, 1_060_000).1, 1);
        Health {
            stopped: true,
            ..ok
        }
        .save(&path)
        .unwrap();
        assert_eq!(status(&path, 1_060_000).1, 2);
        std::fs::write(&path, "{").unwrap();
        assert_eq!(status(&path, 1_060_000).1, 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn each_kind_of_loss_is_a_problem() {
        let ok = Health::default();
        assert!(ok.problems().is_empty());
        for (h, says) in [
            (
                Health {
                    lost_now: 1,
                    ..ok.clone()
                },
                "not inspected",
            ),
            (
                Health {
                    log_lines_lost_now: 1,
                    ..ok.clone()
                },
                "not written",
            ),
            (
                Health {
                    alerts_untold_now: 1,
                    ..ok.clone()
                },
                "not in the log",
            ),
            (
                Health {
                    blocks_failed_now: 1,
                    ..ok.clone()
                },
                "block(s) failed",
            ),
            (
                Health {
                    firewall_unchecked_now: 1,
                    ..ok.clone()
                },
                "of the firewall failed",
            ),
        ] {
            assert_eq!(h.problems().len(), 1);
            assert!(h.message().starts_with("Health: 1 ") && h.problems()[0].contains(says));
        }
    }

    #[test]
    fn the_message_has_no_field_separator() {
        assert!(!Health::default().message().contains(" | "));
        assert_eq!(hash(b"a"), "af63dc4c8601ec8c");
    }
}

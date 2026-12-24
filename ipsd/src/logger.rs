//! `post_detection.log_event`: one line to the console and the event log.
//! A failed write never takes a worker down; the console line still goes
//! out, and the failure is reported on the console.
//!
//! The file has a size limit, for the case that nothing rotates it: past
//! MAX_BYTES no more ALERT lines are written, and RESERVE is left for the
//! lines that say so. Lines not written are counted in `lost`.

use crate::events::log_line;
use chrono::Local;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const MAX_BYTES: u64 = 512 << 20;
pub const RESERVE: u64 = 16 << 20;

/// The file stays open between lines; a lock around it is cheaper than a
/// writer thread (measured) and leaves nothing buffered to lose in a crash.
pub struct Logger {
    writer: Mutex<Writer>,
    pub lost: Arc<AtomicU64>,
}

struct Writer {
    path: Option<String>,
    console: bool,
    file: Option<Open>,
    max_bytes: u64,
    full: bool,
    /// The last write may have stopped in the middle of a line.
    torn: bool,
    checked: Instant,
    failing: bool,
    lost: Arc<AtomicU64>,
}

struct Open {
    file: File,
    inode: Option<u64>,
    size: u64,
}

impl Writer {
    /// Reopened when logrotate has moved it, looked at once a second.
    fn file(&mut self) -> std::io::Result<&mut Open> {
        let path = self.path.as_deref().expect("caller checked");
        if self.file.is_some() && self.checked.elapsed() >= Duration::from_secs(1) {
            self.checked = Instant::now();
            // Missing counts as moved: logrotate renames first, then creates.
            let now = std::fs::metadata(path).ok();
            let open = self.file.as_ref().expect("checked");
            match now {
                // Shorter than what we wrote: emptied in place.
                Some(m) if inode(&m) == open.inode && m.len() >= open.size => {}
                _ => self.file = None,
            }
        }
        if self.file.is_none() {
            let f = OpenOptions::new().create(true).append(true).open(path)?;
            let m = f.metadata()?;
            self.file = Some(Open {
                file: f,
                inode: inode(&m),
                size: m.len(),
            });
        }
        Ok(self.file.as_mut().expect("just opened"))
    }

    fn write(&mut self, line: &str, alert: bool) {
        if self.console {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(line.as_bytes());
        }
        if self.path.is_none() {
            return;
        }
        let max = self.max_bytes;
        let torn = self.torn;
        let written = self.file().and_then(|f| {
            let limit = if alert { max } else { max + RESERVE };
            if f.size + line.len() as u64 > limit {
                return Ok(false);
            }
            let line = if torn {
                format!("\n{line}")
            } else {
                line.to_string()
            };
            f.file.write_all(line.as_bytes())?;
            f.size += line.len() as u64;
            Ok(true)
        });
        match written {
            Ok(true) => {
                self.failing = false;
                self.torn = false;
                self.full &= !alert;
            }
            Ok(false) => {
                self.lost.fetch_add(1, Ordering::Relaxed);
                if !std::mem::replace(&mut self.full, true) {
                    let why = format!(
                        "Log file is at its limit of {} MB; alerts are not written until it is rotated",
                        max >> 20
                    );
                    let line = log_line(&timestamp(), "ERROR", &why, None, None, None, None);
                    self.write(&(line + "\n"), false);
                }
            }
            Err(e) => {
                self.file = None;
                self.torn = true;
                self.lost.fetch_add(1, Ordering::Relaxed);
                if !std::mem::replace(&mut self.failing, true) {
                    // Never println!: it panics when stdout is gone too.
                    let _ = writeln!(
                        std::io::stderr(),
                        "[{}] [ERROR] Failed to write log file: {e}",
                        timestamp()
                    );
                }
            }
        }
    }
}

#[cfg(unix)]
fn inode(m: &std::fs::Metadata) -> Option<u64> {
    Some(std::os::unix::fs::MetadataExt::ino(m))
}
#[cfg(not(unix))]
fn inode(_m: &std::fs::Metadata) -> Option<u64> {
    None // Windows: no rename under an open handle, so nothing to follow
}

#[derive(Default, Clone, Copy)]
pub struct Fields<'a> {
    pub src_ip: Option<&'a str>,
    pub attack: Option<&'a str>,
    pub port: Option<u16>,
    pub response_time: Option<f64>,
}

pub fn timestamp() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S%.3f").to_string()
}

impl Logger {
    pub fn new(path: Option<String>, console: bool) -> Self {
        Self::with_limit(path, console, MAX_BYTES)
    }

    pub fn with_limit(path: Option<String>, console: bool, max_bytes: u64) -> Self {
        let lost = Arc::new(AtomicU64::new(0));
        let w = Writer {
            path,
            console,
            file: None,
            checked: Instant::now(),
            failing: false,
            max_bytes,
            full: false,
            torn: false,
            lost: lost.clone(),
        };
        Logger {
            writer: Mutex::new(w),
            lost,
        }
    }

    pub fn event(&self, event_type: &str, message: &str, f: Fields) {
        let line = log_line(
            &timestamp(),
            event_type,
            message,
            f.src_ip,
            f.attack,
            f.port,
            f.response_time,
        );
        self.put(line, event_type == "ALERT");
    }

    pub fn info(&self, message: &str) {
        self.event("INFO", message, Fields::default());
    }

    /// Write an ALERT line, built by `events`.
    pub fn alert(&self, line: String) {
        self.put(line, true);
    }

    fn put(&self, mut line: String, alert: bool) {
        line.push('\n');
        self.writer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .write(&line, alert);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(name: &str) -> String {
        let p = std::env::temp_dir().join(format!("ipsd-{name}-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p.to_str().unwrap().into()
    }

    #[test]
    fn past_the_limit_alerts_stop_and_health_still_gets_through() {
        let path = log("limit");
        let l = Logger::with_limit(Some(path.clone()), false, 1000);
        for _ in 0..100 {
            l.alert("x".repeat(99));
        }
        l.info("Health: ok");
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().filter(|t| t.starts_with('x')).count(), 10);
        assert_eq!(text.matches("at its limit").count(), 1);
        assert!(text.ends_with("Health: ok\n"));
        assert_eq!(l.lost.load(Ordering::Relaxed), 90);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn follows_logrotate_and_a_file_emptied_in_place() {
        let path = log("rotate");
        let l = Logger::with_limit(Some(path.clone()), false, 1000);
        l.info("one");
        std::fs::rename(&path, format!("{path}.1")).unwrap();
        std::thread::sleep(Duration::from_millis(1050));
        l.info("two");
        assert!(std::fs::read_to_string(&path).unwrap().ends_with("two\n"));
        std::fs::write(&path, "").unwrap();
        std::thread::sleep(Duration::from_millis(1050));
        l.alert("y".repeat(990));
        assert_eq!(std::fs::read_to_string(&path).unwrap().len(), 991);
        assert_eq!(l.lost.load(Ordering::Relaxed), 0);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(format!("{path}.1")).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_full_disk_is_counted_and_nothing_stops() {
        let l = Logger::with_limit(Some("/dev/full".into()), false, 1000);
        l.info("one");
        l.info("two");
        assert_eq!(l.lost.load(Ordering::Relaxed), 2);
    }
}

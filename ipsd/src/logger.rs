//! `post_detection.log_event`: one line to the console and the event log.
//! A failed write never takes a worker down; the console line still goes
//! out, and the failure is reported on the console.

use crate::events::log_line;
use chrono::Local;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Mutex;

pub struct Logger {
    path: Option<String>,
    console: bool,
    lock: Mutex<()>,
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
        Logger {
            path,
            console,
            lock: Mutex::new(()),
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
        self.line(&line);
    }

    pub fn info(&self, message: &str) {
        self.event("INFO", message, Fields::default());
    }

    /// Write a line already formatted (the ALERT line is built by `events`).
    pub fn line(&self, line: &str) {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.console {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{line}");
        }
        if let Some(path) = &self.path {
            let written = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .and_then(|mut f| writeln!(f, "{line}"));
            if let Err(e) = written {
                println!("[{}] [ERROR] Failed to write log file: {e}", timestamp());
            }
        }
    }
}

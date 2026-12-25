//! Running a command line tool: `nft` and `conntrack`. Through a [`Runner`],
//! which tests replace, so that nothing there touches a real firewall.

use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Long enough for one question or one batch; a tool that hangs is killed.
pub const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Default)]
pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub trait Runner: Send + Sync {
    /// Run it with `input` on its standard input.
    fn feed(&self, cmd: &[String], input: &str, timeout: Duration) -> io::Result<Output>;

    fn run(&self, cmd: &[String], timeout: Duration) -> io::Result<Output> {
        self.feed(cmd, "", timeout)
    }
}

pub struct SystemRunner;

impl Runner for SystemRunner {
    fn feed(&self, cmd: &[String], input: &str, timeout: Duration) -> io::Result<Output> {
        let mut child = Command::new(&cmd[0])
            .args(&cmd[1..])
            .stdin(if input.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            let input = input.to_string();
            std::thread::spawn(move || {
                let _ = stdin.write_all(input.as_bytes());
            });
        }
        // Read both pipes on their own threads: a listing longer than the
        // pipe buffer would otherwise block the child and look like a hang.
        let mut out = child.stdout.take().expect("piped");
        let mut err = child.stderr.take().expect("piped");
        let t_out = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = out.read_to_end(&mut b);
            b
        });
        let t_err = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = err.read_to_end(&mut b);
            b
        });
        let start = Instant::now();
        // Most of them take a millisecond or two, and conntrack may run
        // for every request, so look often at first.
        let mut pause = Duration::from_micros(200);
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if start.elapsed() >= timeout {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{} timed out", cmd[0]),
                ));
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_millis(5));
        };
        Ok(Output {
            code: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&t_out.join().unwrap_or_default()).into_owned(),
            stderr: String::from_utf8_lossy(&t_err.join().unwrap_or_default()).into_owned(),
        })
    }
}

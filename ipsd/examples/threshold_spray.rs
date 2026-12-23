//! A spoofed-source spray against the block threshold: how long it takes
//! and what it costs in memory (Linux: resident set from /proc).
//!
//!     cargo run --release --example threshold_spray -- 1000000

use ips_core::threshold::{ThresholdTracker, MAX_TRACKED};
use std::time::Instant;

fn rss_kb() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmRSS:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

fn main() {
    let n: u32 = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(1_000_000);
    let t = ThresholdTracker::new_at(5, 60.0, MAX_TRACKED, 0.0);
    let before = rss_kb();
    let start = Instant::now();
    for i in 0..n {
        // Distinct address-shaped keys, never repeated; in memory only.
        let ip = format!(
            "{}.{}.{}.{}",
            10 + (i >> 24),
            (i >> 16) & 0xff,
            (i >> 8) & 0xff,
            i & 0xff
        );
        t.should_block_at(&ip, 1.0 + i as f64 * 1e-6);
    }
    let secs = start.elapsed().as_secs_f64();
    let st = t.stats();
    println!(
        "{n} distinct sources in {secs:.2}s ({:.0}/s); tracked {} (cap {}), evictions {}; RSS {} -> {} kB",
        n as f64 / secs,
        st.tracked_sources,
        st.max_tracked,
        st.evictions,
        before.map_or("?".into(), |v| v.to_string()),
        rss_kb().map_or("?".into(), |v| v.to_string()),
    );
}

//! ips-core: the detection core of the Rust IPS sensor.
//!
//! Every module here mirrors a piece of the Python sensor and is held to it
//! by parity tests, not by reading the two side by side:
//!
//! * [`normalize`] -- `Handling.matcher.normalize_payload`
//! * [`matcher`]   -- `PatternMatcher.find_all_matches`
//! * [`rules`]     -- `Configurations.config.load_rules` / `apply_extra_ports`
//! * [`config`]    -- the `IPS_*` environment variables
//! * [`packet`]    -- `Handling.sniffer.extract_packet`
//! * [`events`]    -- the ALERT log line, the SIEM message, the ips-eval event
//!
//! The Python sensor stays the reference until the Rust one produces the
//! same events on the same traffic (`ips-eval`, `tests/test_rust_parity.py`).

pub mod blocker;
#[cfg(all(feature = "live", target_os = "linux"))]
pub mod caps;
#[cfg(feature = "live")]
pub mod capture;
pub mod config;
pub mod events;
pub mod firewall;
pub mod logger;
pub mod matcher;
pub mod normalize;
pub mod packet;
pub mod pyfmt;
pub mod rules;
pub mod sensor;
pub mod siem;
pub mod threshold;

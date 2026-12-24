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
//! [`nft`] (the nftables backend) and [`inspect`] (following connections,
//! with [`flows`], [`stream`] and [`http1`]) are ipsd's own.
//!
//! The Python sensor stays the reference until the Rust one produces the
//! same events on the same traffic (`ips-eval`, `tests/test_rust_parity.py`).

pub mod alertgate;
pub mod blocker;
#[cfg(all(feature = "live", target_os = "linux"))]
pub mod caps;
#[cfg(feature = "live")]
pub mod capture;
pub mod config;
pub mod decide;
pub mod events;
pub mod firewall;
pub mod flows;
pub mod health;
pub mod http1;
pub mod inspect;
#[cfg(all(
    feature = "live",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod lockdown;
pub mod logger;
pub mod matcher;
pub mod nft;
pub mod normalize;
pub mod origin;
pub mod packet;
pub mod pyfmt;
pub mod rules;
pub mod sensor;
pub mod siem;
pub mod stats;
pub mod stream;
pub mod threshold;

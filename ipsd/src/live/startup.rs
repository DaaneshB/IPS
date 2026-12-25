//! Everything that has to work before ipsd says that it is running. If one
//! part does not, nothing starts, and the error is what to tell the operator.
//!
//! The order matters: what can be refused without any rights comes first, the
//! collector's name is looked up before the lockdown, and the lockdown comes
//! before any thread, because it covers only the threads started after it.

use ips_core::blocker::{Blocker, Core, Settings};
use ips_core::caps::{self, CAP_NET_ADMIN, CAP_NET_RAW};
use ips_core::capture::{self, LOOPBACK};
use ips_core::config::Config;
use ips_core::logger::{Fields, Logger};
use ips_core::siem;
use ips_core::tool::SystemRunner;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// What the sensor is built from.
pub struct Ready {
    pub capture: capture::Opened,
    /// What the lockdown did, for the log.
    pub locked: &'static str,
    /// Empty if the collector's name could not be looked up.
    pub siem_addrs: Vec<SocketAddr>,
    pub logger: Arc<Logger>,
    /// In block mode.
    pub blocker: Option<Blocker>,
}

pub fn prepare(cfg: &Config, interface: &str) -> Result<Ready, String> {
    if let Some(why) = unsafe_to_block(cfg, interface) {
        return Err(why);
    }
    check_interface(interface)?;
    let block = cfg.mode == "block";
    if block && !caps::has(CAP_NET_ADMIN) {
        return Err(
            "Mode 'block' without the right to change the firewall (CAP_NET_ADMIN).\n\n\
             Every block would fail. Run as root, or add CAP_NET_ADMIN to\n\
             AmbientCapabilities= and CapabilityBoundingSet= in ipsd.service."
                .into(),
        );
    }
    let siem_addrs = siem::resolve(cfg.siem_emit, &cfg.siem_host, &cfg.siem_port);
    let capture = open_capture(cfg, interface)?;
    let locked = lock_down(&capture, block).map_err(|e| {
        format!(
            "Could not make the capture socket receive-only: {e}\n\n\
             Without that, someone who takes over this process can send forged packets\n\
             from this machine. It needs a kernel with seccomp filters."
        )
    })?;
    let logger = Arc::new(Logger::new(Some(cfg.log_file.clone()), true));
    let blocker = block.then(|| open_blocker(cfg, &logger)).transpose()?;
    Ok(Ready {
        capture,
        locked,
        siem_addrs,
        logger,
        blocker,
    })
}

fn refuse_block_on_live(interface: &str) -> String {
    format!(
        "Mode 'block' on interface {interface:?}, which is not loopback.\n\n\
         A few detections within a minute ban the source address in the firewall.\n\
         If a rule fires on your default gateway or DNS resolver, this machine\n\
         loses the network until the ban ends.\n\nPick one:\n\
         \x20 IPS_MODE=alert                 detect and log, ban nobody       <- start here\n\
         \x20 IPS_ALLOWED_IPS=<gw>,<dns>     never block these\n\
         \x20 IPS_CONFIRM_BLOCK=1            yes, really block on live traffic\n\n\
         Anything already blocked:  ipsd list"
    )
}

fn refuse_block_without_allowlist(interface: &str) -> String {
    format!(
        "Mode 'block' on interface {interface:?} with an empty IPS_ALLOWED_IPS.\n\n\
         Your own address could be banned: a few false positives are enough to\n\
         cut you off from this machine.\n\n\
         \x20 IPS_ALLOWED_IPS=<your ip>,<gw>,<dns>"
    )
}

/// Why block mode must not start on this interface. On loopback it always
/// may: nothing there belongs to anyone else.
fn unsafe_to_block(cfg: &Config, interface: &str) -> Option<String> {
    if cfg.mode != "block" || interface == LOOPBACK {
        None
    } else if !cfg.confirm_block {
        Some(refuse_block_on_live(interface))
    } else if !cfg.operator_allowlist {
        Some(refuse_block_without_allowlist(interface))
    } else {
        None
    }
}

fn check_interface(interface: &str) -> Result<(), String> {
    let names = capture::interfaces();
    if names.is_empty() || names.iter().any(|n| n == interface) {
        return Ok(());
    }
    let listing: Vec<String> = names.iter().map(|n| format!("    {n}")).collect();
    Err(format!(
        "Interface {interface:?} does not exist on this machine.\n\n\
         Available:\n{}\n\nSet one with IPS_INTERFACE.",
        listing.join("\n")
    ))
}

fn open_capture(cfg: &Config, interface: &str) -> Result<capture::Opened, String> {
    capture::open(interface, &cfg.bpf_filter).map_err(|e| {
        let filter = match cfg.bpf_filter.as_str() {
            "" => "(none)",
            set => set,
        };
        format!(
            "Could not capture on {interface:?}: {e}\n\n  Filter: {filter}\n\n\
             Capturing needs root or CAP_NET_RAW (see deploy/ipsd.service)."
        )
    })
}

/// Give up what the sensor does not need, once the capture is open and
/// before any thread exists. Returns the line for the log.
fn lock_down(cap: &capture::Opened, block: bool) -> std::io::Result<&'static str> {
    caps::drop_caps(&[CAP_NET_RAW])?;
    if !block {
        caps::drop_caps(&[CAP_NET_ADMIN])?;
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        use std::os::fd::AsRawFd;
        ips_core::lockdown::receive_only(cap.cap.as_raw_fd(), block)?;
        Ok(if block {
            "Capture socket is receive-only; CAP_NET_ADMIN is kept for the firewall tools"
        } else {
            "Capture socket is receive-only and network capabilities are dropped"
        })
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = cap;
        Ok("The capture socket can still send: ipsd has no receive-only filter for this CPU")
    }
}

/// This refusal is logged too: it is the one that a machine with the right
/// settings can meet after an upgrade, with nobody watching the console.
fn open_blocker(cfg: &Config, logger: &Arc<Logger>) -> Result<Blocker, String> {
    let settings = Settings {
        ask_conntrack: cfg.conntrack_check != "off",
        timeout: Duration::from_secs(cfg.block_timeout_seconds as u64),
        max: cfg.block_max as usize,
        allowed: cfg.allowed.clone(),
    };
    match Core::open(settings, Arc::new(SystemRunner), logger.clone()) {
        Ok(core) => Ok(Blocker::start(core)),
        Err(why) => {
            let line = format!("Failed to block: {}", why.replace("\n ", ""));
            logger.event("ERROR", &line, Fields::default());
            Err(format!("Mode 'block', but {why}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_mode_on_a_real_interface_needs_everything_said() {
        let ask = |interface: &str, set: &[(&str, &str)]| {
            let env = |name: &str| {
                let found = set.iter().find(|(n, _)| *n == name);
                found.map(|(_, v)| v.to_string())
            };
            let rules = concat!(env!("CARGO_MANIFEST_DIR"), "/../Configurations/rules.json");
            let cfg = Config::from_env(&env, rules.as_ref()).unwrap();
            unsafe_to_block(&cfg, interface)
        };
        let block = ("IPS_MODE", "block");
        let sure = ("IPS_CONFIRM_BLOCK", "1");
        let mine = ("IPS_ALLOWED_IPS", "198.51.100.7");
        let refused = |set: &[(&str, &str)], hint: &str| {
            let why = ask("eth0", set).unwrap();
            assert!(why.contains(hint), "{why}");
            assert_eq!(ask("lo", set), None);
        };
        refused(&[block, mine], "IPS_CONFIRM_BLOCK=1");
        refused(&[block, sure], "with an empty IPS_ALLOWED_IPS");
        assert_eq!(ask("eth0", &[block, sure, mine]), None);
        assert_eq!(ask("eth0", &[]), None, "alert mode");
    }
}

//! `ipsd list` and `ipsd unblock`: the bans, read back from the kernel, where
//! they outlive the sensor that made them. A running sensor notices a ban
//! that was lifted, and may ban that address again.
//!
//! Exit code 0 done, 1 a ban could not be lifted, 2 the bans could not be
//! read.

use crate::{parse_flags, USAGE};
use anyhow::{bail, Context, Result};
use ips_core::nft;
use ips_core::tool::SystemRunner;
use std::net::IpAddr;
use std::process::ExitCode;

/// None, after saying why: they could not be read.
fn read_bans() -> Option<Vec<IpAddr>> {
    let bans = nft::list(&SystemRunner);
    if let Err(e) = &bans {
        eprintln!("error: {e}");
        if e.to_string().contains("not permitted") {
            eprintln!("  reading the firewall needs root");
        }
    }
    bans.ok()
}

pub fn list(args: &[String]) -> Result<ExitCode> {
    parse_flags(args, &[], &[])?;
    let Some(bans) = read_bans() else {
        return Ok(ExitCode::from(2));
    };
    if bans.is_empty() {
        println!("nothing blocked by this IPS");
    } else {
        println!("{} address(es) blocked by this IPS:", bans.len());
        bans.iter().for_each(|ip| println!("  {ip}"));
    }
    Ok(ExitCode::SUCCESS)
}

pub fn unblock(args: &[String]) -> Result<ExitCode> {
    let (flags, named): (Vec<String>, Vec<String>) =
        (args.iter().cloned()).partition(|a| a.starts_with("--"));
    let flags = parse_flags(&flags, &[], &["--all", "--dry-run"])?;
    let dry = flags.contains_key("--dry-run");
    if flags.contains_key("--all") {
        return unblock_all(dry);
    }
    if named.is_empty() {
        bail!("give an address or --all\n{USAGE}");
    }
    // All of them, before anything is changed.
    let named: Vec<IpAddr> = (named.iter())
        .map(|a| {
            a.parse()
                .with_context(|| format!("{a:?} is not an IP address"))
        })
        .collect::<Result<_>>()?;
    let mut failed = false;
    for ip in &named {
        if dry {
            println!("  would unblock {ip}");
            continue;
        }
        match nft::lift(&SystemRunner, ip) {
            Ok(true) => println!("  unblocked {ip}"),
            Ok(false) => println!("  {ip} was not blocked"),
            Err(e) => {
                failed = true;
                eprintln!("  could not unblock {ip}: {e}");
            }
        }
    }
    Ok(ExitCode::from(failed as u8))
}

fn unblock_all(dry: bool) -> Result<ExitCode> {
    let Some(bans) = read_bans() else {
        return Ok(ExitCode::from(2));
    };
    if bans.is_empty() {
        println!("nothing to unblock");
        return Ok(ExitCode::SUCCESS);
    }
    if !dry {
        if let Err(e) = nft::lift_all(&SystemRunner) {
            eprintln!("  could not unblock all: {e}\n  see what is left: ipsd list");
            return Ok(ExitCode::from(1));
        }
    }
    let done = if dry { "would unblock" } else { "unblocked" };
    bans.iter().for_each(|ip| println!("  {done} {ip}"));
    Ok(ExitCode::SUCCESS)
}

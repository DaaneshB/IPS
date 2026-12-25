//! ips-core: everything ipsd does, as a library; `main.rs` is the command line.
//!
//! In the order a packet meets them:
//!
//! * [`config`], [`rules`] -- the `IPS_*` settings and rules.json, at the start
//! * `capture` (Linux) -- packets off the interface, to one worker per connection
//! * [`packet`] -- addresses, ports and payload of one frame
//! * [`normalize`], [`matcher`] -- which rules a payload trips
//! * [`inspect`] -- the same over a whole connection, with [`flows`],
//!   [`stream`] and [`http1`]
//! * [`sensor`] -- what to do about a match, with [`decide`], [`threshold`]
//!   and [`alertgate`]
//! * [`events`], [`logger`], [`siem`] -- telling people and the SIEM
//! * [`blocker`] -- the ban, once the source is proven ([`origin`],
//!   [`conntrack`]): [`ledger`] is who should be banned, [`nft`] the kernel's
//!   table, [`tool`] runs the commands
//! * [`stats`], [`health`] -- counting every packet, and saying so
//! * `caps`, `lockdown` (Linux) -- giving up every right that is not needed

#[cfg(all(feature = "live", not(target_os = "linux")))]
compile_error!("live capture is Linux only: build without `--features live`");

pub mod alertgate;
pub mod blocker;
#[cfg(feature = "live")]
pub mod caps;
#[cfg(feature = "live")]
pub mod capture;
pub mod config;
pub mod conntrack;
pub mod decide;
pub mod events;
pub mod flows;
pub mod health;
pub mod http1;
pub mod inspect;
pub mod ledger;
#[cfg(all(feature = "live", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub mod lockdown;
pub mod logger;
pub mod matcher;
pub mod nft;
pub mod normalize;
pub mod origin;
pub mod packet;
pub mod rules;
pub mod sensor;
pub mod siem;
pub mod stats;
pub mod stream;
pub mod threshold;
pub mod tool;

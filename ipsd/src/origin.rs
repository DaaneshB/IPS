//! Which captured SYN-ACKs this host wrote itself. One that somebody else
//! wrote in its name must never prove a client (`flows::Handshakes`): that
//! would get an address banned that sent nothing.
//!
//! On Linux Ethernet the kernel's filter leaves out what arrives, so what is
//! seen left through this interface. That is not yet "written here": a
//! bridge's port, a forwarding host and a macvlan's parent pass on frames of
//! others. Where any of it is in doubt nothing is proven, and conntrack is
//! asked about each source instead.

use crate::packet::Packet;
use std::net::IpAddr;
use std::time::Duration;

pub enum Origin {
    Unknown,
    /// Everything on loopback is from this host.
    Loopback,
    Leaving(Leaving),
}

pub struct Leaving {
    interface: String,
    /// Captured before this (after 1970), a SYN-ACK may have arrived.
    since: Duration,
    reached: bool,
    addresses: Vec<IpAddr>,
}

impl Origin {
    /// For an interface whose filter lets no SYN-ACK in from `since` on.
    pub fn leaving(interface: &str, since: Duration) -> Self {
        let mut o = Origin::Leaving(Leaving {
            interface: interface.into(),
            since,
            reached: false,
            addresses: Vec::new(),
        });
        o.refresh();
        o
    }

    pub fn is_known(&self) -> bool {
        !matches!(self, Origin::Unknown)
    }

    /// About once a second: interfaces and addresses change. False if this
    /// just became unknown, which it then stays.
    pub fn refresh(&mut self) -> bool {
        let Origin::Leaving(l) = self else {
            return true;
        };
        if !only_we_send(&l.interface) {
            *self = Origin::Unknown;
            return false;
        }
        // The kernel forwards no IPv4 packet that names an address of its
        // own as the source, but has no such rule for IPv6.
        let v6 = !forwards_v6();
        l.addresses = own_addresses();
        l.addresses.retain(|a| v6 || a.is_ipv4());
        true
    }

    /// Whether this SYN-ACK, captured at `at`, is this host's.
    pub fn wrote(&mut self, p: &Packet<'_>, at: Duration) -> bool {
        match self {
            Origin::Unknown => false,
            Origin::Loopback => true,
            Origin::Leaving(l) => {
                // In capture order, so once reached it stays, whatever the
                // clock does.
                l.reached |= at >= l.since;
                l.reached && l.addresses.contains(&p.src)
            }
        }
    }
}

/// Not a port of a bridge or bond, and nothing built on top of it (macvlan,
/// ipvlan, VLAN). One that was moved to another namespace does not show here.
pub fn only_we_send(interface: &str) -> bool {
    let sys = std::path::Path::new("/sys/class/net").join(interface);
    let Ok(dir) = std::fs::read_dir(&sys) else {
        return false;
    };
    let mut names = dir.map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()));
    names.all(|n| n.is_ok_and(|n| n != "master" && !n.starts_with("upper_")))
}

/// On for all, or by the newer switch that one interface can have alone.
fn forwards_v6() -> bool {
    let conf = std::path::Path::new("/proc/sys/net/ipv6/conf");
    let on = |p: std::path::PathBuf| std::fs::read_to_string(p).is_ok_and(|v| v.trim() != "0");
    on(conf.join("all/forwarding"))
        || std::fs::read_dir(conf)
            .is_ok_and(|mut d| d.any(|e| e.is_ok_and(|e| on(e.path().join("force_forwarding")))))
}

#[cfg(not(all(target_os = "linux", feature = "live")))]
fn own_addresses() -> Vec<IpAddr> {
    Vec::new()
}

#[cfg(all(target_os = "linux", feature = "live"))]
fn own_addresses() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: the kernel's list is read before it is freed, and an address is
    // read as the type its family names.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return out;
        }
        let mut next = list;
        while let Some(i) = next.as_ref() {
            next = i.ifa_next;
            let Some(a) = i.ifa_addr.as_ref() else {
                continue;
            };
            match libc::c_int::from(a.sa_family) {
                libc::AF_INET => {
                    let a = &*i.ifa_addr.cast::<libc::sockaddr_in>();
                    out.push(IpAddr::from(a.sin_addr.s_addr.to_ne_bytes()));
                }
                libc::AF_INET6 => {
                    let a = &*i.ifa_addr.cast::<libc::sockaddr_in6>();
                    out.push(IpAddr::from(a.sin6_addr.s6_addr));
                }
                _ => {}
            }
        }
        libc::freeifaddrs(list);
    }
    out
}

/// Swap the kernel's filter for one that knows the direction. Not through
/// libpcap, which runs a new filter itself on the first packets, where
/// `inbound` cannot be known and refuses them all. Returns from when on no
/// SYN-ACK that arrives is seen, or None if the kernel refused the filter (it
/// takes 4,096 steps): the one libpcap set then stays.
#[cfg(all(target_os = "linux", feature = "live"))]
pub fn attach(cap: &pcap::Capture<pcap::Active>, filter: &str) -> Option<Duration> {
    use std::os::fd::AsRawFd;
    let program = cap.compile(filter, true).ok()?;
    let steps = program.get_instructions();
    const _: () = assert!(size_of::<pcap::BpfInstruction>() == size_of::<libc::sock_filter>());
    let prog = libc::sock_fprog {
        len: steps.len().try_into().ok()?,
        filter: steps.as_ptr() as *mut libc::sock_filter,
    };
    // SAFETY: both types are the kernel's `struct sock_filter`, and the
    // kernel copies the program before the call returns.
    let r = unsafe {
        libc::setsockopt(
            cap.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            std::ptr::addr_of!(prog).cast(),
            size_of_val(&prog) as libc::socklen_t,
        )
    };
    // Some already in the buffer passed the filter before. A packet may get
    // its time a moment after its filter, so a little later than now.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    (r == 0).then_some(now.ok()? + Duration::from_millis(20))
}

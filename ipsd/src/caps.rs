//! Hand ipsd's network capabilities on to the firewall tools it runs.
//!
//! ipsd runs `iptables`, `ipset` and `conntrack` as child processes. An
//! unprivileged process that holds CAP_NET_ADMIN only as a *file*
//! capability (`setcap cap_net_admin,cap_net_raw+eip ipsd`, which is how
//! the container image grants them) loses it across exec, so every block
//! would fail with "Permission denied". Raising the capability into the
//! ambient set makes the children inherit it -- the same thing systemd's
//! `AmbientCapabilities=` does for the service unit.
//!
//! Only capabilities the process already holds are raised; nothing here can
//! gain a privilege, and as root it changes nothing that matters.

pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_NET_RAW: u32 = 13;
const VERSION_3: u32 = 0x2008_0522;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;

#[repr(C)]
struct Header {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Data {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Whether this process may use `cap`.
pub fn has(cap: u32) -> bool {
    let mut header = Header {
        version: VERSION_3,
        pid: 0,
    };
    let mut data = [Data::default(); 2];
    // SAFETY: as in `raise_ambient`.
    let r = unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) };
    r == 0 && data[0].effective & (1 << cap) != 0
}

/// Give up each of `caps` for good, on this thread and every one it starts
/// later: call it before any thread exists. Dropping a permitted capability
/// drops the ambient one too; the bounding set needs CAP_SETPCAP, which only
/// root has, and without it `no_new_privs` (lockdown.rs) keeps an exec from
/// bringing the capability back.
pub fn drop_caps(caps: &[u32]) -> std::io::Result<()> {
    let mut header = Header {
        version: VERSION_3,
        pid: 0,
    };
    let mut data = [Data::default(); 2];
    // SAFETY: as in `raise_ambient`.
    if unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    for c in caps {
        // SAFETY: plain integers; a refusal is expected without CAP_SETPCAP.
        unsafe { libc::prctl(libc::PR_CAPBSET_DROP, *c as libc::c_ulong, 0, 0, 0) };
        let keep = !(1u32 << c);
        data[0].effective &= keep;
        data[0].permitted &= keep;
        data[0].inheritable &= keep;
    }
    // SAFETY: as above; bits are only removed.
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Raise each of `caps` that is permitted into inheritable and ambient.
/// Returns the ones now ambient.
pub fn raise_ambient(caps: &[u32]) -> Vec<u32> {
    let mut header = Header {
        version: VERSION_3,
        pid: 0,
    };
    let mut data = [Data::default(); 2];
    // SAFETY: header and a two-element data array, as capget(2) requires
    // for _LINUX_CAPABILITY_VERSION_3.
    if unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) } != 0 {
        return vec![];
    }
    let held: Vec<u32> = caps
        .iter()
        .copied()
        .filter(|c| data[0].permitted & (1 << c) != 0)
        .collect();
    if held.is_empty() {
        return vec![];
    }
    for c in &held {
        data[0].inheritable |= 1 << c;
        data[0].effective |= 1 << c;
    }
    // SAFETY: as above; only bits already in the permitted set are added.
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } != 0 {
        return vec![];
    }
    held.into_iter()
        .filter(|c| unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, *c as libc::c_ulong, 0, 0) } == 0)
        .collect()
}

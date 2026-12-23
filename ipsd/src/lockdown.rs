//! Make the capture socket receive-only (Linux).
//!
//! A packet socket can also send, forged frames included, and giving up
//! CAP_NET_RAW does not change that for a socket that is already open: a
//! taken-over sensor could still write(2) to it. So a seccomp filter refuses
//! every call that could send on that descriptor or make a second name for
//! it. Capture is not affected: libpcap reads a shared ring and polls.
//!
//! In alert mode the sensor starts no programs, so the calls that could pass
//! the descriptor to another process are refused altogether. In block mode
//! iptables, ipset and conntrack are children that inherit the filter and
//! need sendmsg for netlink, so there it is refused on the descriptor only.

use std::io::{Error, Result};
use std::os::fd::RawFd;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;

// Offsets in struct seccomp_data; the low half of a little-endian u64 argument.
const NR: u32 = 0;
const ARCH: u32 = 4;
const fn arg(n: u32) -> u32 {
    16 + 8 * n
}

const LOAD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const EQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
const GE: u16 = (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16;
const RET: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
const DENY: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;

/// Refused when the given argument is the capture descriptor.
fn on_descriptor() -> Vec<(libc::c_long, u32)> {
    let mut calls = vec![
        (libc::SYS_write, 0),
        (libc::SYS_writev, 0),
        (libc::SYS_pwrite64, 0),
        (libc::SYS_pwritev, 0),
        (libc::SYS_pwritev2, 0),
        (libc::SYS_sendto, 0),
        (libc::SYS_sendmsg, 0),
        (libc::SYS_sendmmsg, 0),
        (libc::SYS_sendfile, 0),
        (libc::SYS_splice, 2),
        (libc::SYS_dup, 0),
        (libc::SYS_dup3, 0),
        (libc::SYS_fcntl, 0),
    ];
    #[cfg(target_arch = "x86_64")]
    calls.push((libc::SYS_dup2, 0));
    calls
}

/// Refused always: they reach a descriptor without naming it in a register.
/// `seccomp` is here because a second filter with a listener can copy any
/// descriptor of the process to a new number (SECCOMP_IOCTL_NOTIF_ADDFD).
const NEVER: [libc::c_long; 7] = [
    libc::SYS_seccomp,
    libc::SYS_io_uring_setup,
    libc::SYS_io_setup,
    libc::SYS_io_submit,
    libc::SYS_pidfd_getfd,
    libc::SYS_ptrace,
    libc::SYS_bpf,
];

fn program(fd: RawFd, starts_programs: bool) -> Vec<libc::sock_filter> {
    let ins = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let deny = ins(RET, 0, 0, DENY);
    let mut p = vec![
        ins(LOAD, 0, 0, ARCH),
        ins(EQ, 1, 0, AUDIT_ARCH),
        deny, // another ABI has other call numbers
        ins(LOAD, 0, 0, NR),
    ];
    if cfg!(target_arch = "x86_64") {
        p.extend([ins(GE, 0, 1, 0x4000_0000), deny]); // x32
    }
    let mut never = NEVER.to_vec();
    if !starts_programs {
        never.extend([libc::SYS_sendmsg, libc::SYS_sendmmsg]);
    }
    for nr in never {
        p.extend([ins(EQ, 0, 1, nr as u32), deny]);
    }
    for (nr, n) in on_descriptor() {
        p.extend([
            ins(EQ, 0, 4, nr as u32),
            ins(LOAD, 0, 0, arg(n)),
            ins(EQ, 0, 1, fd as u32),
            deny,
            ins(LOAD, 0, 0, NR),
        ]);
    }
    p.push(ins(RET, 0, 0, libc::SECCOMP_RET_ALLOW));
    p
}

/// Call once, after the capture is open and before any thread starts. There
/// is no way back, for this process or its children.
pub fn receive_only(fd: RawFd, starts_programs: bool) -> Result<()> {
    let mut filter = program(fd, starts_programs);
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: plain integers; `prog` points at `filter`, which outlives the
    // call, and the kernel copies it.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(Error::last_os_error());
        }
        let r = libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_TSYNC,
            &prog,
        );
        if r != 0 {
            // Above zero: the id of a thread that could not be moved over.
            return Err(if r > 0 {
                Error::other(format!("thread {r} kept its old filter"))
            } else {
                Error::last_os_error()
            });
        }
    }
    Ok(())
}

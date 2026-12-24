//! The receive-only filter on a real packet socket. A file of its own: the
//! filter is for the whole process and cannot be taken off again.
#![cfg(all(
    feature = "live",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

use ips_core::caps::{drop_caps, CAP_NET_ADMIN, CAP_NET_RAW};
use ips_core::lockdown::receive_only;
use std::io::{Error, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// EPERM is the filter's answer, unlike the ones these calls give by themselves.
fn refused(what: &str, r: i64) {
    let e = Error::last_os_error();
    assert!(
        r < 0 && e.raw_os_error() == Some(libc::EPERM),
        "{what}: returned {r}, {e}"
    );
}

#[test]
fn nothing_can_send_on_the_capture_socket() {
    // SAFETY (whole test): system calls on descriptors and buffers that live
    // to the end of the function.
    unsafe {
        let proto = i32::from((libc::ETH_P_ALL as u16).to_be());
        let raw = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto);
        if raw < 0 {
            // CI runs this as root and sets the variable: a skip there is a failure.
            assert!(
                std::env::var_os("IPSD_TEST_AS_ROOT").is_none(),
                "no CAP_NET_RAW"
            );
            eprintln!("skipped: needs root or CAP_NET_RAW");
            return;
        }
        let sock = OwnedFd::from_raw_fd(raw);
        let mut addr: libc::sockaddr_ll = std::mem::zeroed();
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = proto as u16;
        addr.sll_ifindex = libc::if_nametoindex(c"lo".as_ptr()) as i32;
        let len = std::mem::size_of_val(&addr) as u32;
        assert_eq!(libc::bind(raw, std::ptr::addr_of!(addr).cast(), len), 0);
        // An ethertype for experiments, so nothing answers it.
        let mut frame = [0u8; 60];
        (frame[12], frame[13]) = (0x88, 0xb5);
        let buf = frame.as_ptr().cast::<libc::c_void>();

        drop_caps(&[CAP_NET_RAW, CAP_NET_ADMIN]).unwrap();
        assert!(libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto) < 0);
        assert_eq!(
            libc::write(raw, buf, 60),
            60,
            "the hole this closes is still there"
        );

        receive_only(raw, false).unwrap();
        let mut iov = libc::iovec {
            iov_base: buf.cast_mut(),
            iov_len: 60,
        };
        let mut msg: libc::msghdr = std::mem::zeroed();
        (msg.msg_iov, msg.msg_iovlen) = (&mut iov, 1);
        let mut mm = libc::mmsghdr {
            msg_hdr: msg,
            msg_len: 0,
        };
        let mut pipe = [0; 2];
        assert_eq!(libc::pipe(pipe.as_mut_ptr()), 0);
        let null: *mut libc::off_t = std::ptr::null_mut();
        refused("write", libc::write(raw, buf, 60) as i64);
        refused("writev", libc::writev(raw, &iov, 1) as i64);
        refused("pwrite", libc::pwrite(raw, buf, 60, 0) as i64);
        refused("pwritev", libc::pwritev(raw, &iov, 1, 0) as i64);
        refused("send", libc::send(raw, buf, 60, 0) as i64);
        refused("sendmsg", libc::sendmsg(raw, &msg, 0) as i64);
        refused("sendmmsg", libc::sendmmsg(raw, &mut mm, 1, 0) as i64);
        refused("sendfile", libc::sendfile(raw, pipe[0], null, 60) as i64);
        refused(
            "splice",
            libc::splice(pipe[0], null, raw, null, 60, 0) as i64,
        );
        refused("dup", libc::dup(raw).into());
        #[cfg(target_arch = "x86_64")]
        refused("dup2", libc::dup2(raw, 90).into());
        refused("dup3", libc::dup3(raw, 91, 0).into());
        refused("fcntl", libc::fcntl(raw, libc::F_DUPFD, 50).into());
        refused(
            "io_uring_setup",
            libc::syscall(libc::SYS_io_uring_setup, 1, null),
        );
        refused("io_submit", libc::syscall(libc::SYS_io_submit, 0, 0, null));
        refused(
            "pidfd_getfd",
            libc::syscall(libc::SYS_pidfd_getfd, 0, raw, 0),
        );
        // A second filter with a listener could copy the descriptor.
        let listener = libc::SECCOMP_FILTER_FLAG_NEW_LISTENER;
        refused(
            "seccomp",
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                listener,
                null,
            ),
        );
        refused("ptrace", libc::syscall(libc::SYS_ptrace, 0, 0, 0, 0));
        // Other threads and children are under it as well.
        std::thread::spawn(move || {
            let b = [0u8; 60];
            refused(
                "write in a thread",
                libc::write(raw, b.as_ptr().cast(), 60) as i64,
            );
        })
        .join()
        .unwrap();

        // What the sensor needs still works.
        let mut one: i32 = 0;
        let mut n = 4u32;
        let p = std::ptr::addr_of_mut!(one).cast();
        assert_eq!(
            libc::getsockopt(raw, libc::SOL_SOCKET, libc::SO_TYPE, p, &mut n),
            0
        );
        let mut got = [0u8; 100];
        assert!(libc::recv(raw, got.as_mut_ptr().cast(), 100, libc::MSG_DONTWAIT) > 0);
        assert!(libc::dup(pipe[0]) > 0);
        writeln!(std::io::stderr(), "other descriptors still write").unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        c.write_all(b"hello").unwrap();
        assert_eq!(sock.as_raw_fd(), raw);
    }
}

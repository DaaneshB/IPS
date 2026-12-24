//! Field extraction, mirroring `Handling.sniffer.extract_packet`: the source
//! address, the destination port, the payload decoded as UTF-8 with invalid
//! bytes dropped, and whether the source is proven enough to block.
//!
//! KNOWN DIFFERENCE: the Python sensor inspects a payload only when scapy
//! leaves it as a `Raw` layer. Where scapy has a dissector bound to the port
//! (DNS on 53, SMB on 445, NTP, SNMP, ...) and the bytes parse as that
//! protocol, Python never inspects them. This extracts every non-empty TCP
//! or UDP payload. None of the ports in rules.json is affected today (their
//! text payloads stay `Raw`, which the parity test checks on the whole eval
//! corpus), but a rule on such a port would see more traffic here.
//!
//! KNOWN LIMITATION: an IP fragment carries no transport header that can be
//! trusted, so a fragmented packet is skipped (both sensors match one packet
//! at a time and neither reassembles). Later fragments are counted.

use etherparse::{IpNumber, Ipv6ExtensionSlice, LaxNetSlice, LaxSlicedPacket, TcpSlice, UdpSlice};
use std::net::IpAddr;

use crate::normalize::decode_ignore;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extracted {
    pub payload: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    /// TCP with ACK set and SYN clear: the handshake completed, so an
    /// off-path spoofer cannot have sent it. UDP is never blockable.
    pub blockable: bool,
}

/// How the frame starts, from the pcap header's link type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Ethernet,
    /// DLT_RAW / LINKTYPE_IPV4 / LINKTYPE_IPV6: the frame is the IP packet.
    RawIp,
    /// DLT_NULL: a 4-byte address family, then IP. Npcap's loopback device.
    Null,
    /// LINKTYPE_LINUX_SLL: a 16-byte cooked header (`-i any` on Linux).
    LinuxSll,
}

impl Link {
    /// From a pcap link-type number; None for one the sensor cannot read.
    pub fn from_linktype(dlt: i32) -> Option<Link> {
        match dlt {
            1 => Some(Link::Ethernet),
            12 | 14 | 101 | 228 | 229 => Some(Link::RawIp),
            0 | 108 => Some(Link::Null),
            113 => Some(Link::LinuxSll),
            _ => None,
        }
    }
}

/// Why a frame was not inspected. Each one is counted (`stats::Stats`):
/// a sensor that skips traffic must say how much and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// A header that does not parse, or a truncated one.
    Unparsed,
    /// Well-formed, but neither TCP nor UDP (ICMPv6 behind an extension
    /// header, say). The filter lets a few through; no rule covers them.
    Other,
    /// A later IP fragment: no transport header, no ports.
    Fragment,
    /// A bare ACK, SYN, FIN: nothing to inspect. Normal traffic.
    Empty,
}

/// One frame's fields, borrowed from the capture buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub blockable: bool,
    pub payload: &'a [u8],
}

impl Packet<'_> {
    /// Direction-independent, so both halves of a flow reach one worker.
    pub fn worker(&self, workers: usize) -> usize {
        use std::hash::{Hash, Hasher};
        let (a, b) = ((self.src, self.src_port), (self.dst, self.dst_port));
        let mut h = std::hash::DefaultHasher::new();
        (a.min(b), a.max(b)).hash(&mut h);
        (h.finish() % workers as u64) as usize
    }
}

/// Lax on purpose: a length field that disagrees with the captured bytes
/// (snapped or GRO-merged frame) still has a payload worth inspecting, and
/// so does the first fragment. scapy, the reference, reads both.
pub fn parse(frame: &[u8], link: Link) -> Result<Packet<'_>, Skip> {
    let ip = |b| LaxSlicedPacket::from_ip(b).map_err(|_| Skip::Unparsed);
    let sliced = match link {
        Link::Ethernet => LaxSlicedPacket::from_ethernet(frame).map_err(|_| Skip::Unparsed)?,
        Link::RawIp => ip(frame)?,
        Link::Null => ip(frame.get(4..).ok_or(Skip::Unparsed)?)?,
        Link::LinuxSll => ip(frame.get(16..).ok_or(Skip::Unparsed)?)?,
    };
    let (src, dst, body, first): (IpAddr, IpAddr, _, bool) = match sliced.net.as_ref() {
        Some(LaxNetSlice::Ipv4(v)) => (
            v.header().source_addr().into(),
            v.header().destination_addr().into(),
            v.payload(),
            v.header().fragments_offset().value() == 0,
        ),
        Some(LaxNetSlice::Ipv6(v)) => (
            v.header().source_addr().into(),
            v.header().destination_addr().into(),
            v.payload(),
            v.extensions().clone().into_iter().all(|e| match e {
                // By hand: etherparse 0.16 reads the "more fragments" bit as
                // part of the offset, which swaps first and later fragments.
                Ipv6ExtensionSlice::Fragment(f) => f.slice()[2] == 0 && f.slice()[3] & 0xf8 == 0,
                _ => true,
            }),
        ),
        // ARP and the like.
        None if sliced.stop_err.is_none() => return Err(Skip::Other),
        None => return Err(Skip::Unparsed),
    };
    if !first {
        return Err(Skip::Fragment);
    }
    let (src_port, dst_port, payload, blockable) = match body.ip_number {
        IpNumber::TCP => {
            let t = TcpSlice::from_slice(body.payload).map_err(|_| Skip::Unparsed)?;
            (
                t.source_port(),
                t.destination_port(),
                t.payload(),
                t.ack() && !t.syn(),
            )
        }
        IpNumber::UDP => {
            let u = UdpSlice::from_slice_lax(body.payload).map_err(|_| Skip::Unparsed)?;
            (u.source_port(), u.destination_port(), u.payload(), false)
        }
        _ if sliced.stop_err.is_some() => return Err(Skip::Unparsed),
        _ => return Err(Skip::Other),
    };
    if payload.is_empty() {
        return Err(Skip::Empty);
    }
    Ok(Packet {
        src,
        dst,
        src_port,
        dst_port,
        blockable,
        payload,
    })
}

/// The owned form the queue carries (and the replay/parity tests use).
pub fn extract(frame: &[u8], link: Link) -> Option<Extracted> {
    parse(frame, link).ok().map(Extracted::from)
}

impl From<Packet<'_>> for Extracted {
    fn from(p: Packet<'_>) -> Self {
        Extracted {
            payload: decode_ignore(p.payload),
            src_ip: p.src.to_string(),
            dst_ip: p.dst.to_string(),
            src_port: p.src_port,
            dst_port: p.dst_port,
            blockable: p.blockable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    fn tcp(ack: bool, syn: bool, payload: &[u8]) -> Vec<u8> {
        let mut b = PacketBuilder::ethernet2([0; 6], [1; 6])
            .ipv4([192, 0, 2, 9], [192, 0, 2, 1], 64)
            .tcp(40000, 80, 1, 64240);
        if ack {
            b = b.ack(1);
        }
        if syn {
            b = b.syn();
        }
        let mut out = Vec::new();
        b.write(&mut out, payload).unwrap();
        out
    }

    #[test]
    fn tcp_fields_and_blockability() {
        let e = extract(&tcp(true, false, b"GET /?q=1 HTTP/1.1"), Link::Ethernet).unwrap();
        assert_eq!(e.src_ip, "192.0.2.9");
        assert_eq!((e.src_port, e.dst_port), (40000, 80));
        assert!(e.blockable);
        assert!(
            !extract(&tcp(true, true, b"x"), Link::Ethernet)
                .unwrap()
                .blockable
        );
        assert!(
            !extract(&tcp(false, false, b"x"), Link::Ethernet)
                .unwrap()
                .blockable
        );
    }

    #[test]
    fn empty_payload_is_skipped_and_invalid_utf8_dropped() {
        assert!(extract(&tcp(true, false, b""), Link::Ethernet).is_none());
        let e = extract(&tcp(true, false, b"a\xffb"), Link::Ethernet).unwrap();
        assert_eq!(e.payload, "ab");
    }

    #[test]
    fn loopback_link_types() {
        let eth = tcp(true, false, b"GET /x");
        let ip = &eth[14..];
        let mut null = vec![2, 0, 0, 0];
        null.extend_from_slice(ip);
        let mut sll = vec![0u8; 16];
        sll.extend_from_slice(ip);
        for (frame, link) in [(null, Link::Null), (sll, Link::LinuxSll)] {
            let e = extract(&frame, link).unwrap();
            assert_eq!(
                (e.src_ip.as_str(), e.dst_port, e.payload.as_str()),
                ("192.0.2.9", 80, "GET /x")
            );
        }
        assert_eq!(Link::from_linktype(0), Some(Link::Null));
        assert_eq!(Link::from_linktype(147), None);
    }

    #[test]
    fn ipv6_fragments_first_and_later() {
        let mut whole = Vec::new();
        PacketBuilder::ipv6([1; 16], [2; 16], 64)
            .udp(5000, 80)
            .write(&mut whole, b"union select")
            .unwrap();
        // (offset in 8-byte units, more fragments follow)
        for (offset, more, want) in [
            (0u16, 1u16, None),
            (1, 0, Some(Skip::Fragment)),
            (4, 0, Some(Skip::Fragment)),
            (4, 1, Some(Skip::Fragment)),
            (0, 0, None),
        ] {
            let mut f = whole[..40].to_vec();
            f[6] = 44;
            f.extend([17, 0]);
            f.extend((offset << 3 | more).to_be_bytes());
            f.extend([0, 0, 0, 7]);
            f.extend(&whole[40..]);
            let n = (f.len() - 40) as u16;
            f[4..6].copy_from_slice(&n.to_be_bytes());
            assert_eq!(parse(&f, Link::RawIp).err(), want, "{offset} {more}");
        }
    }

    #[test]
    fn both_directions_share_a_worker_and_flows_spread_out() {
        let p = |a: u16, b: u16, x: [u8; 4], y: [u8; 4]| Packet {
            src: x.into(),
            dst: y.into(),
            src_port: a,
            dst_port: b,
            blockable: true,
            payload: b"x",
        };
        let (c, s) = ([192, 0, 2, 9], [192, 0, 2, 1]);
        assert_eq!(p(4000, 80, c, s).worker(4), p(80, 4000, s, c).worker(4));
        let mut workers = [0; 4];
        for port in 1000..2000 {
            workers[p(port, 80, c, s).worker(4)] += 1;
        }
        assert!(workers.iter().all(|&n| n > 150), "{workers:?}");
    }

    #[test]
    fn udp_and_ipv6() {
        let mut out = Vec::new();
        PacketBuilder::ipv6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7],
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        )
        .udp(5000, 389)
        .write(&mut out, b"${jndi:ldap://x}")
        .unwrap();
        let e = extract(&out, Link::RawIp).unwrap();
        assert_eq!(e.src_ip, "2001:db8::7");
        assert_eq!(e.dst_port, 389);
        assert!(!e.blockable);
    }
}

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
//! at a time and neither reassembles; see plan phase 11).

use etherparse::{NetSlice, SlicedPacket, TransportSlice};

use crate::normalize::decode_ignore;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extracted {
    pub payload: String,
    pub src_ip: String,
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

pub fn extract(frame: &[u8], link: Link) -> Option<Extracted> {
    let sliced = match link {
        Link::Ethernet => SlicedPacket::from_ethernet(frame),
        Link::RawIp => SlicedPacket::from_ip(frame),
        // The family word's byte order is the capturing host's; IP's own
        // version nibble is what etherparse reads, so it is skipped unread.
        Link::Null => SlicedPacket::from_ip(frame.get(4..)?),
        Link::LinuxSll => SlicedPacket::from_ip(frame.get(16..)?),
    }
    .ok()?;

    let src_ip = match sliced.net.as_ref()? {
        NetSlice::Ipv4(v4) => v4.header().source_addr().to_string(),
        NetSlice::Ipv6(v6) => v6.header().source_addr().to_string(),
    };

    let (src_port, dst_port, payload, blockable) = match sliced.transport.as_ref()? {
        TransportSlice::Tcp(tcp) => (
            tcp.source_port(),
            tcp.destination_port(),
            tcp.payload(),
            tcp.ack() && !tcp.syn(),
        ),
        TransportSlice::Udp(udp) => (
            udp.source_port(),
            udp.destination_port(),
            udp.payload(),
            false,
        ),
        _ => return None,
    };
    if payload.is_empty() {
        return None;
    }
    Some(Extracted {
        payload: decode_ignore(payload),
        src_ip,
        src_port,
        dst_port,
        blockable,
    })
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

//! Raw frame → [`Packet`] decoding on top of `etherparse`.

use crate::packet::{AppLayer, Packet, TcpFlags, Transport};
use crate::{dns, http};
use chrono::{DateTime, Utc};
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use std::net::IpAddr;

/// Link-layer framing of captured data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    Ethernet,
    /// No link header; the data starts with an IPv4/IPv6 header.
    RawIp,
    /// BSD loopback (DLT_NULL / DLT_LOOP): 4-byte address family header.
    Null,
    /// Linux "cooked" capture v1 (16-byte header).
    LinuxSll,
    /// Linux "cooked" capture v2 (20-byte header).
    LinuxSll2,
}

impl LinkType {
    /// Maps a pcap LINKTYPE_* / DLT_* value.
    pub fn from_pcap(linktype: u32) -> Option<LinkType> {
        Some(match linktype {
            1 => LinkType::Ethernet,
            0 | 108 => LinkType::Null,
            12 | 14 | 101 | 228 | 229 => LinkType::RawIp,
            113 => LinkType::LinuxSll,
            276 => LinkType::LinuxSll2,
            _ => return None,
        })
    }
}

/// Decodes one captured frame. Returns `None` for non-IP traffic (ARP, STP...)
/// and for frames too damaged to parse.
pub fn decode(link: LinkType, ts: DateTime<Utc>, data: &[u8], wire_len: usize) -> Option<Packet> {
    let sliced = match link {
        LinkType::Ethernet => SlicedPacket::from_ethernet(data).ok()?,
        LinkType::RawIp => SlicedPacket::from_ip(data).ok()?,
        LinkType::Null => SlicedPacket::from_ip(data.get(4..)?).ok()?,
        LinkType::LinuxSll | LinkType::LinuxSll2 => {
            let (proto_off, hdr_len) = if link == LinkType::LinuxSll { (14, 16) } else { (0, 20) };
            let proto = u16::from_be_bytes([*data.get(proto_off)?, *data.get(proto_off + 1)?]);
            if proto != 0x0800 && proto != 0x86DD {
                return None;
            }
            SlicedPacket::from_ip(data.get(hdr_len..)?).ok()?
        }
    };

    let (src_ip, dst_ip, ttl, ip_proto, ip_payload): (IpAddr, IpAddr, u8, u8, &[u8]) = match &sliced.net {
        Some(NetSlice::Ipv4(v4)) => {
            let h = v4.header();
            (
                IpAddr::V4(h.source_addr()),
                IpAddr::V4(h.destination_addr()),
                h.ttl(),
                v4.payload().ip_number.0,
                v4.payload().payload,
            )
        }
        Some(NetSlice::Ipv6(v6)) => {
            let h = v6.header();
            (
                IpAddr::V6(h.source_addr()),
                IpAddr::V6(h.destination_addr()),
                h.hop_limit(),
                v6.payload().ip_number.0,
                v6.payload().payload,
            )
        }
        #[allow(unreachable_patterns)]
        _ => return None,
    };

    let mut pkt = Packet {
        ts,
        src_ip,
        dst_ip,
        transport: Transport::Other(ip_proto),
        src_port: 0,
        dst_port: 0,
        tcp_flags: TcpFlags::default(),
        ttl,
        wire_len: wire_len.max(data.len()),
        payload: Vec::new(),
        app: AppLayer::None,
    };

    match &sliced.transport {
        Some(TransportSlice::Tcp(tcp)) => {
            pkt.transport = Transport::Tcp;
            pkt.src_port = tcp.source_port();
            pkt.dst_port = tcp.destination_port();
            let mut f = 0u8;
            for (set, bit) in [
                (tcp.fin(), TcpFlags::FIN),
                (tcp.syn(), TcpFlags::SYN),
                (tcp.rst(), TcpFlags::RST),
                (tcp.psh(), TcpFlags::PSH),
                (tcp.ack(), TcpFlags::ACK),
                (tcp.urg(), TcpFlags::URG),
                (tcp.ece(), TcpFlags::ECE),
                (tcp.cwr(), TcpFlags::CWR),
            ] {
                if set {
                    f |= bit;
                }
            }
            pkt.tcp_flags = TcpFlags(f);
            pkt.payload = tcp.payload().to_vec();
        }
        Some(TransportSlice::Udp(udp)) => {
            pkt.transport = Transport::Udp;
            pkt.src_port = udp.source_port();
            pkt.dst_port = udp.destination_port();
            pkt.payload = udp.payload().to_vec();
        }
        Some(TransportSlice::Icmpv4(icmp)) => {
            pkt.transport = Transport::Icmp;
            pkt.payload = icmp.payload().to_vec();
        }
        Some(TransportSlice::Icmpv6(icmp)) => {
            pkt.transport = Transport::Icmp;
            pkt.payload = icmp.payload().to_vec();
        }
        #[allow(unreachable_patterns)]
        _ => {
            // Fragments or unsupported transports: keep the raw IP payload.
            pkt.payload = ip_payload.to_vec();
        }
    }

    pkt.app = parse_app(&pkt);
    Some(pkt)
}

fn parse_app(pkt: &Packet) -> AppLayer {
    if pkt.payload.is_empty() {
        return AppLayer::None;
    }
    let dns_port = |p: u16| p == 53 || p == 5353 || p == 5355;
    match pkt.transport {
        Transport::Udp if dns_port(pkt.src_port) || dns_port(pkt.dst_port) => {
            dns::parse(&pkt.payload).map(AppLayer::Dns).unwrap_or(AppLayer::None)
        }
        Transport::Tcp if (pkt.src_port == 53 || pkt.dst_port == 53) && pkt.payload.len() > 14 => {
            dns::parse(&pkt.payload[2..]).map(AppLayer::Dns).unwrap_or(AppLayer::None)
        }
        Transport::Tcp if http::looks_like_request(&pkt.payload) => {
            http::parse(&pkt.payload).map(AppLayer::Http).unwrap_or(AppLayer::None)
        }
        _ => AppLayer::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    fn eth_tcp(payload: &[u8], syn: bool) -> Vec<u8> {
        let b = PacketBuilder::ethernet2([1; 6], [2; 6]).ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64).tcp(40000, 80, 1, 1024);
        let b = if syn { b.syn() } else { b.ack(1).psh() };
        let mut out = Vec::new();
        b.write(&mut out, payload).unwrap();
        out
    }

    #[test]
    fn decodes_tcp_http() {
        let frame = eth_tcp(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n", false);
        let p = decode(LinkType::Ethernet, Utc::now(), &frame, frame.len()).unwrap();
        assert_eq!(p.transport, Transport::Tcp);
        assert_eq!(p.dst_port, 80);
        assert_eq!(p.src_ip.to_string(), "10.0.0.1");
        assert!(p.tcp_flags.has(TcpFlags::ACK | TcpFlags::PSH));
        assert_eq!(p.http().unwrap().uri, "/a");
    }

    #[test]
    fn decodes_syn() {
        let frame = eth_tcp(b"", true);
        let p = decode(LinkType::Ethernet, Utc::now(), &frame, frame.len()).unwrap();
        assert!(p.tcp_flags.is_syn());
        assert_eq!(p.app, AppLayer::None);
    }

    #[test]
    fn decodes_udp_dns_ipv6() {
        let q = dns::build_query(7, "example.org", 28);
        let mut frame = Vec::new();
        PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv6([0xfe; 16], [0xfd; 16], 32)
            .udp(5555, 53)
            .write(&mut frame, &q)
            .unwrap();
        let p = decode(LinkType::Ethernet, Utc::now(), &frame, frame.len()).unwrap();
        assert!(p.src_ip.is_ipv6());
        assert_eq!(p.ttl, 32);
        assert_eq!(p.dns().unwrap().questions[0].name, "example.org");
    }

    #[test]
    fn decodes_null_and_raw() {
        let mut ip = Vec::new();
        PacketBuilder::ipv4([127, 0, 0, 1], [127, 0, 0, 1], 64).udp(1, 2).write(&mut ip, b"hi").unwrap();
        let p = decode(LinkType::RawIp, Utc::now(), &ip, ip.len()).unwrap();
        assert_eq!(p.payload, b"hi");
        let mut null = vec![2, 0, 0, 0];
        null.extend_from_slice(&ip);
        assert!(decode(LinkType::Null, Utc::now(), &null, null.len()).is_some());
    }

    #[test]
    fn ignores_non_ip() {
        let arp = [0xffu8; 14 + 28];
        let mut frame = arp.to_vec();
        frame[12] = 0x08;
        frame[13] = 0x06;
        assert!(decode(LinkType::Ethernet, Utc::now(), &frame, frame.len()).is_none());
        assert!(decode(LinkType::Ethernet, Utc::now(), &[0u8; 3], 3).is_none());
    }
}

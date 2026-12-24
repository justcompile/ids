//! Raw frame → [`Packet`] decoding on top of `etherparse`.

use crate::packet::{AppLayer, Packet, TcpFlags, Transport};
use crate::{dns, http, tls};
use etherparse::{LaxNetSlice, LaxSlicedPacket, NetSlice, SlicedPacket, TransportSlice};
use jiff::Timestamp;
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
pub fn decode(link: LinkType, ts: Timestamp, data: &[u8], wire_len: usize) -> Option<Packet> {
    let (data_l3, is_eth) = match link {
        LinkType::Ethernet => (data, true),
        LinkType::RawIp => (data, false),
        LinkType::Null => (data.get(4..)?, false),
        LinkType::LinuxSll | LinkType::LinuxSll2 => {
            let (proto_off, hdr_len) = if link == LinkType::LinuxSll { (14, 16) } else { (0, 20) };
            let proto = u16::from_be_bytes([*data.get(proto_off)?, *data.get(proto_off + 1)?]);
            if proto != 0x0800 && proto != 0x86DD {
                return None;
            }
            (data.get(hdr_len..)?, false)
        }
    };
    // Only frames the capture itself cut short are parsed leniently. A frame
    // that is complete but claims more data than it holds is malformed: hosts
    // drop it, so accepting it would let an attacker feed us fake traffic.
    let missing = wire_len.saturating_sub(data.len());
    let Layers { src_ip, dst_ip, ttl, ip_proto, ip_payload, transport } =
        if missing == 0 { slice_strict(data_l3, is_eth)? } else { slice_truncated(data_l3, is_eth)? };

    let mut pkt = Packet {
        ts,
        src_ip,
        dst_ip,
        transport: Transport::Other(ip_proto),
        src_port: 0,
        dst_port: 0,
        tcp_flags: TcpFlags::default(),
        tcp_seq: 0,
        ttl,
        wire_len: wire_len.max(data.len()),
        payload: Vec::new(),
        payload_missing: missing,
        app: AppLayer::None,
    };

    match &transport {
        Some(TransportSlice::Tcp(tcp)) => {
            pkt.transport = Transport::Tcp;
            pkt.src_port = tcp.source_port();
            pkt.tcp_seq = tcp.sequence_number();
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

/// The parts of a sliced frame that [`decode`] needs.
struct Layers<'a> {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    ttl: u8,
    ip_proto: u8,
    ip_payload: &'a [u8],
    transport: Option<TransportSlice<'a>>,
}

/// Builds [`Layers`] from either slice type; their IP slices share method
/// names but no trait.
macro_rules! layers {
    ($net:ident, $sliced:expr) => {{
        let sliced = $sliced;
        let (src_ip, dst_ip, ttl, ip_proto, ip_payload) = match &sliced.net {
            Some($net::Ipv4(v4)) => {
                let (h, p) = (v4.header(), v4.payload());
                (IpAddr::V4(h.source_addr()), IpAddr::V4(h.destination_addr()), h.ttl(), p.ip_number.0, p.payload)
            }
            Some($net::Ipv6(v6)) => {
                let (h, p) = (v6.header(), v6.payload());
                (IpAddr::V6(h.source_addr()), IpAddr::V6(h.destination_addr()), h.hop_limit(), p.ip_number.0, p.payload)
            }
            #[allow(unreachable_patterns)]
            _ => return None,
        };
        Some(Layers { src_ip, dst_ip, ttl, ip_proto, ip_payload, transport: sliced.transport })
    }};
}

fn slice_strict(data: &[u8], ethernet: bool) -> Option<Layers<'_>> {
    layers!(
        NetSlice,
        if ethernet { SlicedPacket::from_ethernet(data).ok()? } else { SlicedPacket::from_ip(data).ok()? }
    )
}

/// For frames cut short by the capture: tolerates missing payload, but not
/// missing or invalid headers.
fn slice_truncated(data: &[u8], ethernet: bool) -> Option<Layers<'_>> {
    let sliced =
        if ethernet { LaxSlicedPacket::from_ethernet(data).ok()? } else { LaxSlicedPacket::from_ip(data).ok()? };
    if sliced.stop_err.is_some() {
        return None;
    }
    layers!(LaxNetSlice, sliced)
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
        // Any port: TLS is often used away from 443. A ClientHello split over
        // several segments is completed later by `tls::HelloAssembler`.
        Transport::Tcp if tls::looks_like_handshake(&pkt.payload) => match tls::parse_client_hello(&pkt.payload) {
            tls::Parsed::Hello(h) => AppLayer::Tls(h),
            _ => AppLayer::None,
        },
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
        let p = decode(LinkType::Ethernet, Timestamp::now(), &frame, frame.len()).unwrap();
        assert_eq!(p.transport, Transport::Tcp);
        assert_eq!(p.dst_port, 80);
        assert_eq!(p.src_ip.to_string(), "10.0.0.1");
        assert!(p.tcp_flags.has(TcpFlags::ACK | TcpFlags::PSH));
        assert_eq!(p.http().unwrap().uri, "/a");
    }

    #[test]
    fn decodes_syn() {
        let frame = eth_tcp(b"", true);
        let p = decode(LinkType::Ethernet, Timestamp::now(), &frame, frame.len()).unwrap();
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
        let p = decode(LinkType::Ethernet, Timestamp::now(), &frame, frame.len()).unwrap();
        assert!(p.src_ip.is_ipv6());
        assert_eq!(p.ttl, 32);
        assert_eq!(p.dns().unwrap().questions[0].name, "example.org");
    }

    #[test]
    fn decodes_null_and_raw() {
        let mut ip = Vec::new();
        PacketBuilder::ipv4([127, 0, 0, 1], [127, 0, 0, 1], 64).udp(1, 2).write(&mut ip, b"hi").unwrap();
        let p = decode(LinkType::RawIp, Timestamp::now(), &ip, ip.len()).unwrap();
        assert_eq!(p.payload, b"hi");
        let mut null = vec![2, 0, 0, 0];
        null.extend_from_slice(&ip);
        assert!(decode(LinkType::Null, Timestamp::now(), &null, null.len()).is_some());
    }

    #[test]
    fn decodes_frames_cut_by_snaplen() {
        let body = [&b"GET /a HTTP/1.1\r\nHost: x\r\n"[..], &[b'A'; 900]].concat();
        let frame = eth_tcp(&body, false);
        // 54 bytes of Ethernet, IPv4 and TCP headers, then the request line.
        let p = decode(LinkType::Ethernet, Timestamp::now(), &frame[..96], frame.len()).unwrap();
        assert_eq!((p.transport, p.dst_port), (Transport::Tcp, 80));
        assert_eq!(p.payload, &body[..42]);
        assert_eq!(p.payload_len(), body.len());
        assert_eq!(p.wire_len, frame.len());
        assert_eq!(p.http().unwrap().uri, "/a");

        let q = dns::build_query(7, "example.org", 28);
        let mut udp = Vec::new();
        PacketBuilder::ipv6([0xfe; 16], [0xfd; 16], 32)
            .udp(5555, 53)
            .write(&mut udp, &[&q[..], &[0; 300]].concat())
            .unwrap();
        let p = decode(LinkType::RawIp, Timestamp::now(), &udp[..96], udp.len()).unwrap();
        assert_eq!(p.dns().unwrap().questions[0].name, "example.org");
        assert_eq!(p.payload_len(), q.len() + 300);
    }

    #[test]
    fn skips_frames_cut_inside_headers() {
        let frame = eth_tcp(b"payload", false);
        for keep in [10, 20, 40, 53] {
            assert!(decode(LinkType::Ethernet, Timestamp::now(), &frame[..keep], frame.len()).is_none(), "kept {keep}");
        }
        assert!(decode(LinkType::Ethernet, Timestamp::now(), &frame[..54], frame.len()).is_some());
    }

    #[test]
    fn rejects_complete_frames_with_false_lengths() {
        // The same bytes as a cut frame, but nothing was cut: a malformed
        // packet that no host would accept.
        let frame = eth_tcp(&[b'A'; 900], false);
        assert!(decode(LinkType::Ethernet, Timestamp::now(), &frame[..96], 96).is_none());
    }

    #[test]
    fn ignores_non_ip() {
        let arp = [0xffu8; 14 + 28];
        let mut frame = arp.to_vec();
        frame[12] = 0x08;
        frame[13] = 0x06;
        assert!(decode(LinkType::Ethernet, Timestamp::now(), &frame, frame.len()).is_none());
        assert!(decode(LinkType::Ethernet, Timestamp::now(), &[0u8; 3], 3).is_none());
    }
}

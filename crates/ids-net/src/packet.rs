use crate::dns::DnsMessage;
use crate::http::HttpRequest;
use crate::tls::ClientHello;
use chrono::{DateTime, Utc};
use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Transport {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

impl Transport {
    pub fn name(self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
            Transport::Icmp => "icmp",
            Transport::Other(_) => "ip",
        }
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// TCP flag bits, in wire order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
    pub const ECE: u8 = 0x40;
    pub const CWR: u8 = 0x80;

    pub fn has(self, bits: u8) -> bool {
        self.0 & bits == bits
    }

    /// A connection-opening SYN (SYN set, ACK clear).
    pub fn is_syn(self) -> bool {
        self.has(Self::SYN) && !self.has(Self::ACK)
    }

    pub fn is_synack(self) -> bool {
        self.has(Self::SYN | Self::ACK)
    }

    /// Snort-style letters, e.g. "SA" for SYN+ACK.
    pub fn letters(self) -> String {
        const MAP: [(u8, char); 8] = [
            (TcpFlags::FIN, 'F'),
            (TcpFlags::SYN, 'S'),
            (TcpFlags::RST, 'R'),
            (TcpFlags::PSH, 'P'),
            (TcpFlags::ACK, 'A'),
            (TcpFlags::URG, 'U'),
            (TcpFlags::ECE, 'E'),
            (TcpFlags::CWR, 'C'),
        ];
        MAP.iter().filter(|(b, _)| self.0 & b != 0).map(|(_, c)| *c).collect()
    }

    pub fn from_letter(c: char) -> Option<u8> {
        Some(match c.to_ascii_uppercase() {
            'F' => Self::FIN,
            'S' => Self::SYN,
            'R' => Self::RST,
            'P' => Self::PSH,
            'A' => Self::ACK,
            'U' => Self::URG,
            'E' => Self::ECE,
            'C' => Self::CWR,
            _ => return None,
        })
    }
}

/// Parsed application layer content, when recognised.
#[derive(Debug, Clone, PartialEq)]
pub enum AppLayer {
    None,
    Dns(DnsMessage),
    Http(HttpRequest),
    Tls(ClientHello),
}

/// A decoded IP packet with everything the detectors need.
#[derive(Debug, Clone)]
pub struct Packet {
    pub ts: DateTime<Utc>,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub transport: Transport,
    /// Zero for transports without ports.
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: TcpFlags,
    /// TCP sequence number (0 for other transports).
    pub tcp_seq: u32,
    pub ttl: u8,
    /// Bytes on the wire (original length, not the captured length).
    pub wire_len: usize,
    /// Captured payload; shorter than what was sent if the capture cut the
    /// packet (snaplen). See [`payload_len`](Self::payload_len).
    pub payload: Vec<u8>,
    /// Payload bytes that were on the wire but not captured.
    pub payload_missing: usize,
    pub app: AppLayer,
}

impl Packet {
    /// Payload size on the wire, including bytes the capture cut off.
    pub fn payload_len(&self) -> usize {
        self.payload.len() + self.payload_missing
    }

    pub fn ts_secs(&self) -> f64 {
        ids_core::util::ts_secs(self.ts)
    }

    pub fn is_tcp(&self) -> bool {
        self.transport == Transport::Tcp
    }

    pub fn is_udp(&self) -> bool {
        self.transport == Transport::Udp
    }

    pub fn dns(&self) -> Option<&DnsMessage> {
        match &self.app {
            AppLayer::Dns(d) => Some(d),
            _ => None,
        }
    }

    pub fn http(&self) -> Option<&HttpRequest> {
        match &self.app {
            AppLayer::Http(h) => Some(h),
            _ => None,
        }
    }

    pub fn tls(&self) -> Option<&ClientHello> {
        match &self.app {
            AppLayer::Tls(t) => Some(t),
            _ => None,
        }
    }

    pub fn ports(&self) -> (Option<u16>, Option<u16>) {
        match self.transport {
            Transport::Tcp | Transport::Udp => (Some(self.src_port), Some(self.dst_port)),
            _ => (None, None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags() {
        let f = TcpFlags(TcpFlags::SYN);
        assert!(f.is_syn());
        assert!(!TcpFlags(TcpFlags::SYN | TcpFlags::ACK).is_syn());
        assert_eq!(TcpFlags(TcpFlags::SYN | TcpFlags::ACK).letters(), "SA");
        assert_eq!(TcpFlags(0x29).letters(), "FPU");
    }
}

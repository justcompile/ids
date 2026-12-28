//! Drops the copies of a packet captured on several interfaces at once: on
//! a bridge and its ports (a veth), on a bond and its members, or on a VLAN
//! and its parent. Analysed twice, one connection would count twice towards
//! scans, floods and volumes, and its stream would look retransmitted.
//!
//! A copy is the same packet (addresses, ports, sequence number, flags and
//! payload; not the TTL, which routing lowers) seen on another interface
//! within 50 ms. A packet seen again on the same interface is kept: that is
//! a retransmission, or an attack, and either way the network carried it
//! twice.

use crate::packet::Packet;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};

/// How far apart two copies' timestamps can be.
const WINDOW_NS: i128 = 50_000_000;
/// The most packets remembered; at line rate on a busy link, the window
/// holds fewer.
const MAX_SEEN: usize = 1 << 18;
/// Bytes of payload compared, enough to tell packets apart.
const PAYLOAD_BYTES: usize = 256;

#[derive(Default)]
pub struct Duplicates {
    /// Packet key to when and where it was last seen.
    seen: HashMap<u64, (i128, u16)>,
    newest: i128,
    last_prune: i128,
    /// Copies dropped so far.
    pub dropped: u64,
}

impl Duplicates {
    pub fn new() -> Duplicates {
        Duplicates::default()
    }

    /// Whether `p`, captured on interface number `iface`, is a copy of a
    /// packet already seen on another one. Records it if not.
    pub fn is_copy(&mut self, iface: u16, p: &Packet) -> bool {
        let ts = p.ts.as_nanosecond();
        let key = key(p);
        if let Some(&(t, i)) = self.seen.get(&key) {
            if i != iface && (ts - t).abs() <= WINDOW_NS {
                self.dropped += 1;
                return true;
            }
        }
        self.seen.insert(key, (ts, iface));
        self.newest = self.newest.max(ts);
        if self.newest - self.last_prune > WINDOW_NS * 4 || self.seen.len() > MAX_SEEN {
            let cutoff = self.newest - WINDOW_NS * 2;
            self.seen.retain(|_, (t, _)| *t >= cutoff);
            self.last_prune = self.newest;
            if self.seen.len() > MAX_SEEN {
                self.seen.clear();
            }
        }
        false
    }
}

fn key(p: &Packet) -> u64 {
    let mut h = DefaultHasher::new();
    (p.src_ip, p.dst_ip, p.transport, p.src_port, p.dst_port, p.tcp_seq, p.tcp_flags).hash(&mut h);
    p.payload_len().hash(&mut h);
    p.payload[..p.payload.len().min(PAYLOAD_BYTES)].hash(&mut h);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{AppLayer, TcpFlags, Transport};
    use jiff::{SignedDuration, Timestamp};

    fn pkt(ms: i64, seq: u32, payload: &[u8], ttl: u8) -> Packet {
        Packet {
            ts: Timestamp::UNIX_EPOCH + SignedDuration::from_millis(1_800_000_000_000 + ms),
            src_ip: "172.17.0.2".parse().unwrap(),
            dst_ip: "172.17.0.3".parse().unwrap(),
            transport: Transport::Tcp,
            src_port: 40000,
            dst_port: 80,
            tcp_flags: TcpFlags(0x18),
            tcp_seq: seq,
            ttl,
            wire_len: 54 + payload.len(),
            payload: payload.to_vec(),
            payload_missing: 0,
            app: AppLayer::None,
        }
    }

    #[test]
    fn drops_copies_from_other_interfaces() {
        let mut d = Duplicates::new();
        let p = pkt(0, 1, b"GET / HTTP/1.1\r\n", 64);
        assert!(!d.is_copy(0, &p));
        // The same packet on the bridge and on the other veth.
        assert!(d.is_copy(1, &p));
        assert!(d.is_copy(2, &pkt(1, 1, b"GET / HTTP/1.1\r\n", 63)), "routed: one hop less");
        // Seen again where it was first: a retransmission, kept.
        assert!(!d.is_copy(0, &pkt(200, 1, b"GET / HTTP/1.1\r\n", 64)));
        // Another packet, or the same one too long after.
        assert!(!d.is_copy(1, &pkt(201, 2, b"GET / HTTP/1.1\r\n", 64)));
        assert!(!d.is_copy(1, &pkt(201, 1, b"GET /x HTTP/1.1\r\n", 64)));
        assert!(!d.is_copy(2, &pkt(400, 1, b"GET / HTTP/1.1\r\n", 64)));
        assert_eq!(d.dropped, 2);
    }

    #[test]
    fn copies_may_arrive_out_of_order() {
        // Each interface is read on its own thread.
        let mut d = Duplicates::new();
        assert!(!d.is_copy(1, &pkt(10, 7, b"x", 64)));
        assert!(d.is_copy(0, &pkt(9, 7, b"x", 64)));
    }

    #[test]
    fn forgets_old_packets() {
        let mut d = Duplicates::new();
        for i in 0..10_000u32 {
            d.is_copy(0, &pkt(i64::from(i), i, b"x", 64));
        }
        assert!(d.seen.len() < 1000, "{}", d.seen.len());
    }
}

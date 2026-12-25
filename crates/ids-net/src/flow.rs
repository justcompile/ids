//! Bidirectional flow tracking keyed by the 5-tuple.

use crate::packet::{Packet, TcpFlags, Transport};
use serde::Serialize;
use std::collections::HashMap;
use std::net::IpAddr;

/// Direction-independent flow key: endpoints are ordered so both directions
/// of a conversation map to the same key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub a: (IpAddr, u16),
    pub b: (IpAddr, u16),
    pub transport: Transport,
}

impl FlowKey {
    pub fn of(pkt: &Packet) -> FlowKey {
        Self::between((pkt.src_ip, pkt.src_port), (pkt.dst_ip, pkt.dst_port), pkt.transport)
    }

    fn between(s: (IpAddr, u16), d: (IpAddr, u16), transport: Transport) -> FlowKey {
        let (a, b) = if s <= d { (s, d) } else { (d, s) };
        FlowKey { a, b, transport }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Flow {
    /// The endpoint that sent the first packet we saw.
    pub client: (IpAddr, u16),
    pub server: (IpAddr, u16),
    pub transport: &'static str,
    #[serde(skip)]
    proto: Transport,
    pub first_ts: f64,
    pub last_ts: f64,
    pub pkts_to_server: u64,
    pub pkts_to_client: u64,
    pub bytes_to_server: u64,
    pub bytes_to_client: u64,
    pub syn_seen: bool,
    pub synack_seen: bool,
    pub closed: bool,
    /// Sequence number of each side's first byte, if its SYN was seen.
    #[serde(skip)]
    start_to_server: Option<u32>,
    #[serde(skip)]
    start_to_client: Option<u32>,
}

impl Flow {
    pub fn key(&self) -> FlowKey {
        FlowKey::between(self.client, self.server, self.proto)
    }

    pub fn duration(&self) -> f64 {
        self.last_ts - self.first_ts
    }
    pub fn established(&self) -> bool {
        self.syn_seen && self.synack_seen
    }
}

/// What a packet did to the flow table.
#[derive(Debug, Clone, Copy)]
pub struct FlowUpdate {
    /// This packet created the flow.
    pub is_new: bool,
    /// The packet travels client → server.
    pub to_server: bool,
    /// Sequence number of the sender's first byte, if its SYN was seen.
    pub stream_start: Option<u32>,
}

pub struct FlowTable {
    flows: HashMap<FlowKey, Flow>,
    timeout: f64,
    max_flows: usize,
    pub total_flows: u64,
}

impl FlowTable {
    pub fn new(timeout_secs: f64, max_flows: usize) -> Self {
        FlowTable { flows: HashMap::new(), timeout: timeout_secs, max_flows, total_flows: 0 }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Well over capacity: [`expire`](Self::expire) should not wait.
    pub fn overfull(&self) -> bool {
        self.flows.len() > self.max_flows + self.max_flows / 10
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn get(&self, key: &FlowKey) -> Option<&Flow> {
        self.flows.get(key)
    }

    pub fn update(&mut self, pkt: &Packet) -> FlowUpdate {
        let key = FlowKey::of(pkt);
        let ts = pkt.ts_secs();
        let len = pkt.wire_len as u64;
        let src = (pkt.src_ip, pkt.src_port);

        // A fresh SYN on a closed flow starts a new conversation (port reuse).
        let restart =
            pkt.tcp_flags.is_syn() && self.flows.get(&key).is_some_and(|f| f.closed || ts - f.last_ts > self.timeout);
        if restart {
            self.flows.remove(&key);
        }

        let mut is_new = false;
        let flow = self.flows.entry(key).or_insert_with(|| {
            is_new = true;
            // If the first packet we see is a SYN-ACK, the sender is the server.
            let (client, server) = if pkt.tcp_flags.is_synack() {
                ((pkt.dst_ip, pkt.dst_port), src)
            } else {
                (src, (pkt.dst_ip, pkt.dst_port))
            };
            Flow {
                client,
                server,
                transport: pkt.transport.name(),
                proto: pkt.transport,
                first_ts: ts,
                last_ts: ts,
                pkts_to_server: 0,
                pkts_to_client: 0,
                bytes_to_server: 0,
                bytes_to_client: 0,
                syn_seen: false,
                synack_seen: false,
                closed: false,
                start_to_server: None,
                start_to_client: None,
            }
        });
        if is_new {
            self.total_flows += 1;
        }
        let to_server = flow.client == src;
        if to_server {
            flow.pkts_to_server += 1;
            flow.bytes_to_server += len;
        } else {
            flow.pkts_to_client += 1;
            flow.bytes_to_client += len;
        }
        let start = if to_server { &mut flow.start_to_server } else { &mut flow.start_to_client };
        if pkt.is_tcp() && pkt.tcp_flags.has(TcpFlags::SYN) {
            *start = Some(pkt.tcp_seq.wrapping_add(1));
        }
        let stream_start = *start;
        flow.last_ts = flow.last_ts.max(ts);
        if pkt.transport == Transport::Tcp {
            let f = pkt.tcp_flags;
            if f.is_syn() {
                flow.syn_seen = true;
            }
            if f.is_synack() {
                flow.synack_seen = true;
            }
            if f.has(TcpFlags::RST) || f.has(TcpFlags::FIN) {
                flow.closed = true;
            }
        }
        FlowUpdate { is_new, to_server, stream_start }
    }

    /// Removes and returns flows idle for longer than the timeout (closed TCP
    /// flows expire after a short grace period). If the table is over
    /// capacity, the least recently active flows are evicted too.
    pub fn expire(&mut self, now: f64) -> Vec<Flow> {
        let timeout = self.timeout;
        let mut expired = Vec::new();
        self.flows.retain(|_, f| {
            let idle = now - f.last_ts;
            let dead = idle > timeout || (f.closed && idle > 5.0);
            if dead {
                expired.push(f.clone());
            }
            !dead
        });
        if self.flows.len() > self.max_flows {
            let mut by_age: Vec<(FlowKey, f64)> = self.flows.iter().map(|(k, f)| (*k, f.last_ts)).collect();
            by_age.sort_by(|x, y| x.1.total_cmp(&y.1));
            let excess = self.flows.len() - self.max_flows * 9 / 10;
            for (k, _) in by_age.into_iter().take(excess) {
                if let Some(f) = self.flows.remove(&k) {
                    expired.push(f);
                }
            }
        }
        expired
    }

    pub fn iter(&self) -> impl Iterator<Item = &Flow> {
        self.flows.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::AppLayer;
    use jiff::Timestamp;

    fn pkt(src: &str, sp: u16, dst: &str, dp: u16, flags: u8, t: i64) -> Packet {
        Packet {
            ts: Timestamp::from_second(t).unwrap(),
            src_ip: src.parse().unwrap(),
            dst_ip: dst.parse().unwrap(),
            transport: Transport::Tcp,
            src_port: sp,
            dst_port: dp,
            tcp_flags: TcpFlags(flags),
            tcp_seq: 0,
            ttl: 64,
            wire_len: 60,
            payload: vec![],
            payload_missing: 0,
            app: AppLayer::None,
        }
    }

    #[test]
    fn bidirectional_tracking() {
        let mut t = FlowTable::new(60.0, 1000);
        let u = t.update(&pkt("10.0.0.1", 5000, "10.0.0.2", 80, TcpFlags::SYN, 100));
        assert!(u.is_new && u.to_server);
        let u = t.update(&pkt("10.0.0.2", 80, "10.0.0.1", 5000, TcpFlags::SYN | TcpFlags::ACK, 100));
        assert!(!u.is_new && !u.to_server);
        assert_eq!(t.len(), 1);
        let f = t.iter().next().unwrap();
        assert!(f.established());
        assert_eq!(f.client.1, 5000);
        assert_eq!(f.bytes_to_client, 60);
    }

    #[test]
    fn synack_first_identifies_server() {
        let mut t = FlowTable::new(60.0, 1000);
        t.update(&pkt("10.0.0.2", 80, "10.0.0.1", 5000, TcpFlags::SYN | TcpFlags::ACK, 1));
        let f = t.iter().next().unwrap();
        assert_eq!(f.server.1, 80);
    }

    #[test]
    fn expiry_and_restart() {
        let mut t = FlowTable::new(60.0, 1000);
        t.update(&pkt("10.0.0.1", 5000, "10.0.0.2", 80, TcpFlags::SYN, 0));
        t.update(&pkt("10.0.0.1", 5000, "10.0.0.2", 80, TcpFlags::FIN | TcpFlags::ACK, 1));
        // Port reuse after close starts a new flow.
        let u = t.update(&pkt("10.0.0.1", 5000, "10.0.0.2", 80, TcpFlags::SYN, 2));
        assert!(u.is_new);
        assert_eq!(t.total_flows, 2);
        assert!(t.expire(30.0).is_empty());
        assert_eq!(t.expire(100.0).len(), 1);
        assert!(t.is_empty());
    }

    #[test]
    fn capacity_eviction() {
        let mut t = FlowTable::new(1e9, 10);
        for i in 0..20u16 {
            t.update(&pkt("10.0.0.1", 1000 + i, "10.0.0.2", 80, TcpFlags::SYN, i64::from(i)));
        }
        let evicted = t.expire(20.0);
        assert_eq!(evicted.len(), 11);
        assert_eq!(t.len(), 9);
        // The oldest were evicted.
        assert!(evicted.iter().all(|f| f.client.1 < 1011));
    }
}

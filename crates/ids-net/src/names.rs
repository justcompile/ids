//! Server names recovered from DNS: which name each client looked up to get
//! the address it then connects to.
//!
//! Connections often carry no name of their own: Encrypted Client Hello
//! hides the real server name, beacons and scanners connect to bare
//! addresses, and plain TCP/UDP has no name at all. The DNS lookup just
//! before the connection usually fills the gap. Names are kept per client,
//! because one address (a CDN's) serves many names.

use crate::packet::Packet;
use std::collections::HashMap;
use std::net::IpAddr;

/// Keep a name at least this long, whatever its TTL: connections and
/// beacons outlive short TTLs, and clients do not always look up again.
const MIN_KEEP_SECS: f64 = 3600.0;
const MAX_KEEP_SECS: f64 = 86_400.0;
const DEFAULT_MAX_ENTRIES: usize = 65_536;
const GC_EVERY_SECS: f64 = 60.0;

struct Entry {
    name: String,
    expires: f64,
}

pub struct NameCache {
    names: HashMap<(IpAddr, IpAddr), Entry>,
    max_entries: usize,
    last_gc: f64,
}

impl Default for NameCache {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_ENTRIES)
    }
}

impl NameCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// A cache that holds at most `max_entries` (client, address) pairs.
    pub fn with_capacity(max_entries: usize) -> Self {
        NameCache { names: HashMap::new(), max_entries, last_gc: 0.0 }
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Learns from a DNS response: the client is the packet's destination.
    pub fn on_packet(&mut self, pkt: &Packet) {
        let Some(dns) = pkt.dns() else { return };
        let now = pkt.ts_secs();
        if now - self.last_gc > GC_EVERY_SECS {
            self.names.retain(|_, e| e.expires > now);
            self.last_gc = now;
        }
        for (name, addr, ttl) in dns.resolved() {
            let keep = f64::from(ttl).clamp(MIN_KEEP_SECS, MAX_KEEP_SECS);
            let key = (pkt.dst_ip, addr);
            if self.names.len() >= self.max_entries && !self.names.contains_key(&key) {
                return; // full of live entries: keep the older names
            }
            self.names.insert(key, Entry { name: name.to_string(), expires: now + keep });
        }
    }

    /// The name `client` looked up to reach `server`, if still current.
    pub fn lookup(&self, client: IpAddr, server: IpAddr, now: f64) -> Option<&str> {
        self.names.get(&(client, server)).filter(|e| e.expires > now).map(|e| e.name.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode, LinkType};
    use std::net::Ipv4Addr;

    fn response(t: f64, client: Ipv4Addr, name: &str, addrs: &[&str], ttl: u32) -> Packet {
        let q = crate::dns::build_query(1, name, 1);
        let addrs: Vec<IpAddr> = addrs.iter().map(|a| a.parse().unwrap()).collect();
        let r = crate::dns::build_response(&q, None, &addrs, ttl);
        let mut frame = Vec::new();
        etherparse::PacketBuilder::ethernet2([2; 6], [4; 6])
            .ipv4([10, 0, 0, 2], client.octets(), 64)
            .udp(53, 40_000)
            .write(&mut frame, &r)
            .unwrap();
        decode(LinkType::Ethernet, ids_core::util::secs_to_ts(t), &frame, frame.len()).unwrap()
    }

    #[test]
    fn names_are_per_client_and_expire() {
        let (a, b) = (Ipv4Addr::new(10, 0, 0, 20), Ipv4Addr::new(10, 0, 0, 21));
        let cdn: IpAddr = "104.16.1.2".parse().unwrap();
        let mut c = NameCache::new();
        c.on_packet(&response(1000.0, a, "shop.example", &["104.16.1.2", "104.16.1.3"], 30));
        c.on_packet(&response(1000.0, b, "news.example", &["104.16.1.2"], 30));
        assert_eq!(c.lookup(a.into(), cdn, 1001.0), Some("shop.example"));
        assert_eq!(c.lookup(b.into(), cdn, 1001.0), Some("news.example"));
        assert_eq!(c.lookup(a.into(), "104.16.1.3".parse().unwrap(), 1001.0), Some("shop.example"));
        // A short TTL is kept for an hour, then the name goes.
        assert_eq!(c.lookup(a.into(), cdn, 1000.0 + 3599.0), Some("shop.example"));
        assert_eq!(c.lookup(a.into(), cdn, 1000.0 + 3601.0), None);
        // A newer lookup replaces the name.
        c.on_packet(&response(1100.0, a, "other.example", &["104.16.1.2"], 30));
        assert_eq!(c.lookup(a.into(), cdn, 1101.0), Some("other.example"));
    }

    #[test]
    fn bounded() {
        let mut c = NameCache::with_capacity(2);
        let client = Ipv4Addr::new(10, 0, 0, 20);
        c.on_packet(&response(0.0, client, "a.example", &["192.0.2.1", "192.0.2.2", "192.0.2.3"], 60));
        assert_eq!(c.len(), 2);
        assert_eq!(c.lookup(client.into(), "192.0.2.3".parse().unwrap(), 1.0), None);
        // Expired entries make room.
        c.on_packet(&response(4000.0, client, "b.example", &["192.0.2.9"], 60));
        assert_eq!(c.lookup(client.into(), "192.0.2.9".parse().unwrap(), 4001.0), Some("b.example"));
    }
}

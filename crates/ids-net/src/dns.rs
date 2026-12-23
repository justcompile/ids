//! Minimal, allocation-light DNS message parser: header, questions, and the
//! address and alias records of responses.

use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Most answers we read from one response.
const MAX_ANSWERS: usize = 64;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
}

/// The record data we use; anything else is `Other`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsAnswer {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub data: RData,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DnsMessage {
    pub id: u16,
    pub is_response: bool,
    pub opcode: u8,
    pub rcode: u8,
    pub questions: Vec<DnsQuestion>,
    pub answer_count: u16,
    /// Answer records of a response (up to 64; malformed records end the list).
    pub answers: Vec<DnsAnswer>,
}

impl DnsMessage {
    pub fn first_query(&self) -> Option<&DnsQuestion> {
        self.questions.first()
    }

    /// The addresses a successful response gives for the name asked, with
    /// their TTLs. CNAME chains are followed implicitly: resolvers return the
    /// whole chain, and every address in the answer belongs to the question.
    pub fn resolved(&self) -> impl Iterator<Item = (&str, IpAddr, u32)> {
        let name = self.first_query().filter(|_| self.is_response && self.rcode == 0).map(|q| q.name.as_str());
        self.answers.iter().filter_map(move |a| {
            let ip = match a.data {
                RData::A(v4) => IpAddr::V4(v4),
                RData::Aaaa(v6) => IpAddr::V6(v6),
                _ => return None,
            };
            Some((name?, ip, a.ttl))
        })
    }
}

pub fn qtype_name(t: u16) -> &'static str {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        10 => "NULL",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        65 => "HTTPS",
        252 => "AXFR",
        255 => "ANY",
        _ => "OTHER",
    }
}

pub fn qtype_from_name(s: &str) -> Option<u16> {
    Some(match s.to_ascii_uppercase().as_str() {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "NULL" => 10,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "HTTPS" => 65,
        "AXFR" => 252,
        "ANY" => 255,
        other => return other.parse().ok(),
    })
}

/// Parses a DNS message (UDP payload, or TCP payload without the length prefix).
pub fn parse(buf: &[u8]) -> Option<DnsMessage> {
    if buf.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    let opcode = ((flags >> 11) & 0xf) as u8;
    // Reject obviously non-DNS payloads that happen to use port 53.
    if qdcount == 0 || qdcount > 16 || opcode > 6 {
        return None;
    }
    let mut pos = 12;
    let mut questions = Vec::with_capacity(qdcount as usize);
    for _ in 0..qdcount {
        let (name, next) = read_name(buf, pos)?;
        if next + 4 > buf.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([buf[next], buf[next + 1]]);
        pos = next + 4;
        questions.push(DnsQuestion { name, qtype });
    }
    let is_response = flags & 0x8000 != 0;
    let answers = if is_response { read_answers(buf, pos, ancount) } else { Vec::new() };
    Some(DnsMessage { id, is_response, opcode, rcode: (flags & 0xf) as u8, questions, answer_count: ancount, answers })
}

/// Reads up to `count` resource records starting at `pos`, stopping at the
/// first malformed one.
fn read_answers(buf: &[u8], mut pos: usize, count: u16) -> Vec<DnsAnswer> {
    let mut out = Vec::new();
    for _ in 0..usize::from(count).min(MAX_ANSWERS) {
        let Some((name, next)) = read_name(buf, pos) else { break };
        let Some(fixed) = buf.get(next..next + 10) else { break };
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let ttl = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
        let rdlen = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
        let start = next + 10;
        let Some(rdata) = buf.get(start..start + rdlen) else { break };
        let data = match (rtype, rdlen) {
            (1, 4) => RData::A(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])),
            (28, 16) => RData::Aaaa(Ipv6Addr::from(<[u8; 16]>::try_from(rdata).expect("16 bytes"))),
            // The alias may point back into the message, so read it from `buf`.
            (5, _) => match read_name(buf, start) {
                Some((alias, end)) if end <= start + rdlen => RData::Cname(alias),
                _ => break,
            },
            _ => RData::Other,
        };
        out.push(DnsAnswer { name, rtype, ttl, data });
        pos = start + rdlen;
    }
    out
}

/// Reads a (possibly compressed) domain name; returns it and the offset just
/// past the name in the original position.
fn read_name(buf: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end_pos = None;
    let mut jumps = 0;
    loop {
        let len = *buf.get(pos)? as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *buf.get(pos + 1)? as usize;
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 16 || ptr >= buf.len() {
                return None;
            }
            pos = ptr;
            continue;
        }
        if len > 63 {
            return None;
        }
        let label = buf.get(pos + 1..pos + 1 + len)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|&b| if b.is_ascii_graphic() { (b as char).to_ascii_lowercase() } else { '?' }));
        if name.len() > 255 {
            return None;
        }
        pos += 1 + len;
    }
    Some((name, end_pos.unwrap_or(pos)))
}

/// Encodes a query (used by the traffic synthesiser and tests).
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + name.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

/// Encodes a response to `query` (from [`build_query`]) answering with
/// `addrs`, behind a CNAME when `alias` is given; for the traffic synthesiser
/// and tests.
pub fn build_response(query: &[u8], alias: Option<&str>, addrs: &[IpAddr], ttl: u32) -> Vec<u8> {
    let mut out = query.to_vec();
    out[2] |= 0x80; // QR
    out[3] |= 0x80; // RA
    let count = addrs.len() + usize::from(alias.is_some());
    out[6..8].copy_from_slice(&(count as u16).to_be_bytes());
    let mut owner = vec![0xc0, 12]; // pointer to the question name
    if let Some(alias) = alias {
        let target_at = out.len() + 12;
        let mut target = Vec::new();
        for label in alias.trim_end_matches('.').split('.') {
            target.push(label.len() as u8);
            target.extend_from_slice(label.as_bytes());
        }
        target.push(0);
        out.extend_from_slice(&owner);
        out.extend_from_slice(&[0, 5, 0, 1]);
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(target.len() as u16).to_be_bytes());
        out.extend_from_slice(&target);
        owner = vec![0xc0 | (target_at >> 8) as u8, target_at as u8];
    }
    for ip in addrs {
        let (rtype, data): (u16, Vec<u8>) = match ip {
            IpAddr::V4(v4) => (1, v4.octets().to_vec()),
            IpAddr::V6(v6) => (28, v6.octets().to_vec()),
        };
        out.extend_from_slice(&owner);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(&data);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_addresses_behind_a_cname() {
        let q = build_query(7, "www.Example.com", 1);
        let v6: IpAddr = "2001:db8::5".parse().unwrap();
        let r = build_response(&q, Some("edge.cdn.example.net"), &["93.184.216.34".parse().unwrap(), v6], 300);
        let m = parse(&r).unwrap();
        assert!(m.is_response);
        assert_eq!(m.answer_count, 3);
        assert_eq!(m.answers[0].data, RData::Cname("edge.cdn.example.net".into()));
        assert_eq!(m.answers[1].name, "edge.cdn.example.net");
        let got: Vec<_> = m.resolved().collect();
        assert_eq!(got, vec![("www.example.com", "93.184.216.34".parse().unwrap(), 300), ("www.example.com", v6, 300)]);
        // A query, or a failed response, resolves nothing.
        assert_eq!(parse(&q).unwrap().resolved().count(), 0);
        let mut nx = r.clone();
        nx[3] |= 3; // NXDOMAIN
        assert_eq!(parse(&nx).unwrap().resolved().count(), 0);
    }

    #[test]
    fn truncated_answers_keep_the_complete_ones() {
        let q = build_query(7, "a.example", 1);
        let r = build_response(&q, None, &["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()], 60);
        for cut in q.len()..r.len() {
            let m = parse(&r[..cut]).unwrap();
            assert!(m.answers.len() <= 1, "cut at {cut}");
        }
        assert_eq!(parse(&r).unwrap().answers.len(), 2);
        // A wrong-length A record is not an address.
        let mut bad = r.clone();
        let rdlen_at = q.len() + 10;
        bad[rdlen_at + 1] = 3;
        assert!(parse(&bad).unwrap().resolved().all(|(_, ip, _)| ip != "192.0.2.1".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn roundtrip_query() {
        let q = build_query(0x1234, "www.Example.com", 1);
        let m = parse(&q).unwrap();
        assert_eq!(m.id, 0x1234);
        assert!(!m.is_response);
        assert_eq!(m.questions[0].name, "www.example.com");
        assert_eq!(qtype_name(m.questions[0].qtype), "A");
    }

    #[test]
    fn compressed_name() {
        // Header, then question "a.b" at 12, then a name that is a pointer to 12.
        let mut q = build_query(1, "a.b", 16);
        q[5] = 2; // qdcount = 2
        q.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
        let m = parse(&q).unwrap();
        assert_eq!(m.questions.len(), 2);
        assert_eq!(m.questions[1].name, "a.b");
    }

    #[test]
    fn rejects_garbage_and_loops() {
        assert!(parse(b"hello").is_none());
        let mut q = vec![0u8; 12];
        q[5] = 1;
        q.extend_from_slice(&[0xC0, 12]); // pointer to itself
        assert!(parse(&q).is_none());
    }

    #[test]
    fn qtype_names() {
        assert_eq!(qtype_from_name("txt"), Some(16));
        assert_eq!(qtype_from_name("99"), Some(99));
        assert_eq!(qtype_from_name("bogus"), None);
    }
}

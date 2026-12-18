//! Minimal, allocation-light DNS message parser (header + questions).

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DnsMessage {
    pub id: u16,
    pub is_response: bool,
    pub opcode: u8,
    pub rcode: u8,
    pub questions: Vec<DnsQuestion>,
    pub answer_count: u16,
}

impl DnsMessage {
    pub fn first_query(&self) -> Option<&DnsQuestion> {
        self.questions.first()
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
    Some(DnsMessage {
        id,
        is_response: flags & 0x8000 != 0,
        opcode,
        rcode: (flags & 0xf) as u8,
        questions,
        answer_count: ancount,
    })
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

#[cfg(test)]
mod tests {
    use super::*;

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

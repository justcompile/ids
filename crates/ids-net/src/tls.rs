//! TLS ClientHello parsing: server name (SNI), ALPN and the JA4 fingerprint.
//!
//! The ClientHello is the last unencrypted message a client sends, so it is
//! where encrypted traffic can still be characterised. Modern browsers often
//! send one larger than a TCP segment (post-quantum key shares), so
//! [`HelloAssembler`] buffers the first client bytes of a connection until
//! the message is complete.
//!
//! JA4 is by FoxIO (<https://github.com/FoxIO-LLC/ja4>, BSD 3-Clause); this
//! is an implementation of its specification for TLS over TCP.

use crate::packet::Packet;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;

/// Largest ClientHello we reassemble. Real ones are well under 4 KiB.
pub const MAX_HELLO_BYTES: usize = 32 * 1024;
/// Connections with an incomplete ClientHello tracked at once.
const MAX_PENDING: usize = 4096;
/// Give up on an incomplete ClientHello after this long.
const PENDING_TIMEOUT_SECS: f64 = 10.0;

const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const EXT_SNI: u16 = 0x0000;
const EXT_ALPN: u16 = 0x0010;
const EXT_SIG_ALGS: u16 = 0x000d;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_ECH: u16 = 0xfe0d;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClientHello {
    /// Highest version offered (supported_versions, else the legacy field).
    pub version: u16,
    /// Requested server name, lower-cased.
    pub sni: Option<String>,
    /// Offered application protocols, e.g. `h2`, `http/1.1`.
    pub alpn: Vec<String>,
    pub ja4: String,
    /// Offers Encrypted Client Hello. The real server name is then encrypted
    /// and `sni` is the provider's public name. Chrome also sends a decoy
    /// ("GREASE") ECH extension on most connections, so this alone does not
    /// mean the name is hidden.
    pub ech: bool,
}

impl ClientHello {
    /// "1.3", "1.2"... or the hex value for anything else.
    pub fn version_name(&self) -> String {
        match self.version {
            0x0304 => "1.3".into(),
            0x0303 => "1.2".into(),
            0x0302 => "1.1".into(),
            0x0301 => "1.0".into(),
            0x0300 => "ssl3".into(),
            v => format!("{v:04x}"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Hello(ClientHello),
    /// Starts like a ClientHello but more bytes are needed.
    Incomplete,
    /// Not a ClientHello, or malformed.
    Invalid,
}

/// True if `payload` starts with a TLS handshake record header.
pub fn looks_like_handshake(payload: &[u8]) -> bool {
    payload.len() >= 3 && payload[0] == HANDSHAKE && payload[1] == 3 && payload[2] <= 4
}

/// Parses a ClientHello from the start of a client's TCP stream. The
/// message may span several TLS records.
pub fn parse_client_hello(stream: &[u8]) -> Parsed {
    if !looks_like_handshake(stream) {
        return Parsed::Invalid;
    }
    // Collect handshake bytes from consecutive records until the message is whole.
    let mut msg = Vec::new();
    let mut pos = 0;
    let mut want: Option<usize> = None;
    while want.is_none_or(|w| msg.len() < w) {
        let Some(hdr) = stream.get(pos..pos + 5) else { return Parsed::Incomplete };
        if hdr[0] != HANDSHAKE || hdr[1] != 3 {
            return Parsed::Invalid;
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len == 0 || len > 16 * 1024 + 2048 {
            return Parsed::Invalid;
        }
        let Some(body) = stream.get(pos + 5..pos + 5 + len) else { return Parsed::Incomplete };
        msg.extend_from_slice(body);
        pos += 5 + len;
        if want.is_none() && msg.len() >= 4 {
            if msg[0] != CLIENT_HELLO {
                return Parsed::Invalid;
            }
            let n = (msg[1] as usize) << 16 | (msg[2] as usize) << 8 | msg[3] as usize;
            if n > MAX_HELLO_BYTES {
                return Parsed::Invalid;
            }
            want = Some(4 + n);
        }
    }
    parse_handshake(&msg[..want.unwrap_or(0)], 't')
}

/// Parses a ClientHello handshake message (no record header), as carried in
/// QUIC CRYPTO frames. `proto` is the JA4 protocol: `t` (TCP) or `q` (QUIC).
pub fn parse_handshake(msg: &[u8], proto: char) -> Parsed {
    let [ty, a, b, c, ..] = *msg else { return Parsed::Incomplete };
    let n = (a as usize) << 16 | (b as usize) << 8 | c as usize;
    if ty != CLIENT_HELLO || n > MAX_HELLO_BYTES {
        return Parsed::Invalid;
    }
    let Some(body) = msg.get(4..4 + n) else { return Parsed::Incomplete };
    match parse_body(body, proto) {
        Some(h) => Parsed::Hello(h),
        None => Parsed::Invalid,
    }
}

/// Bounds-checked reader over a byte slice.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec8(&mut self) -> Option<Reader<'a>> {
        let n = self.u8()? as usize;
        self.take(n).map(Reader)
    }
    fn vec16(&mut self) -> Option<Reader<'a>> {
        let n = self.u16()? as usize;
        self.take(n).map(Reader)
    }
    fn u16s(mut self) -> Option<Vec<u16>> {
        if !self.0.len().is_multiple_of(2) {
            return None;
        }
        let mut v = Vec::with_capacity(self.0.len() / 2);
        while !self.0.is_empty() {
            v.push(self.u16()?);
        }
        Some(v)
    }
}

/// GREASE values (RFC 8701): 0x0a0a, 0x1a1a ... 0xfafa.
fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

fn parse_body(body: &[u8], proto: char) -> Option<ClientHello> {
    let mut r = Reader(body);
    let legacy_version = r.u16()?;
    r.take(32)?; // random
    r.vec8()?; // session id
    let ciphers: Vec<u16> = r.vec16()?.u16s()?.into_iter().filter(|c| !is_grease(*c)).collect();
    r.vec8()?; // compression methods
    let mut extensions = Vec::new();
    let mut sni = None;
    let mut alpn_raw: Vec<&[u8]> = Vec::new();
    let mut sig_algs = Vec::new();
    let mut versions = Vec::new();
    let mut ech = false;
    if !r.0.is_empty() {
        let mut exts = r.vec16()?;
        while !exts.0.is_empty() {
            let ty = exts.u16()?;
            let mut data = exts.vec16()?;
            if is_grease(ty) {
                continue;
            }
            extensions.push(ty);
            match ty {
                EXT_SNI => {
                    let mut list = data.vec16()?;
                    while !list.0.is_empty() {
                        let kind = list.u8()?;
                        let name = list.vec16()?.0;
                        if kind == 0 && sni.is_none() {
                            let s = String::from_utf8_lossy(name).trim_end_matches('.').to_ascii_lowercase();
                            sni = Some(s);
                        }
                    }
                }
                EXT_ALPN => {
                    let mut list = data.vec16()?;
                    while !list.0.is_empty() {
                        alpn_raw.push(list.vec8()?.0);
                    }
                }
                EXT_SIG_ALGS => sig_algs = data.vec16()?.u16s()?.into_iter().filter(|s| !is_grease(*s)).collect(),
                EXT_SUPPORTED_VERSIONS => {
                    versions = data.vec8()?.u16s()?.into_iter().filter(|v| !is_grease(*v)).collect()
                }
                EXT_ECH => ech = true,
                _ => {}
            }
        }
    }
    let version = versions.iter().copied().max().unwrap_or(legacy_version);
    let ja4 = ja4(proto, version, &ciphers, &extensions, alpn_raw.first().copied(), &sig_algs);
    Some(ClientHello {
        version,
        sni,
        alpn: alpn_raw.iter().map(|a| String::from_utf8_lossy(a).into_owned()).collect(),
        ja4,
        ech,
    })
}

/// JA4 of a ClientHello. `proto` is `t` for TCP or `q` for QUIC;
/// `ciphers`, `extensions` and `sig_algs` are in wire order with GREASE
/// removed, and `extensions` includes SNI and ALPN.
pub fn ja4(
    proto: char,
    version: u16,
    ciphers: &[u16],
    extensions: &[u16],
    first_alpn: Option<&[u8]>,
    sig_algs: &[u16],
) -> String {
    let ver = match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    };
    let sni = if extensions.contains(&EXT_SNI) { 'd' } else { 'i' };
    let alpn = match first_alpn {
        None | Some([]) => "00".to_string(),
        Some(a) => {
            let (first, last) = (a[0], a[a.len() - 1]);
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
                format!("{}{}", first as char, last as char)
            } else {
                let (f, l) = (format!("{first:02x}"), format!("{last:02x}"));
                format!("{}{}", &f[..1], &l[1..])
            }
        }
    };
    let a = format!("{proto}{ver}{sni}{:02}{:02}{alpn}", ciphers.len().min(99), extensions.len().min(99));

    let hex_list = |v: &[u16]| v.iter().map(|x| format!("{x:04x}")).collect::<Vec<_>>().join(",");
    let hash12 = |s: &str| hex::encode(Sha256::digest(s.as_bytes()))[..12].to_string();

    let mut sorted_ciphers = ciphers.to_vec();
    sorted_ciphers.sort_unstable();
    let b = if sorted_ciphers.is_empty() { "000000000000".to_string() } else { hash12(&hex_list(&sorted_ciphers)) };

    let mut exts: Vec<u16> = extensions.iter().copied().filter(|e| *e != EXT_SNI && *e != EXT_ALPN).collect();
    exts.sort_unstable();
    let c = if exts.is_empty() {
        "000000000000".to_string()
    } else if sig_algs.is_empty() {
        hash12(&hex_list(&exts))
    } else {
        hash12(&format!("{}_{}", hex_list(&exts), hex_list(sig_algs)))
    };
    format!("{a}_{b}_{c}")
}

type ConnKey = (IpAddr, u16, IpAddr, u16);

struct Pending {
    next_seq: u32,
    buf: Vec<u8>,
    started: f64,
}

/// Reassembles ClientHellos that span several TCP segments. Feed it every
/// TCP packet whose application layer was not already recognised.
#[derive(Default)]
pub struct HelloAssembler {
    pending: HashMap<ConnKey, Pending>,
    last_gc: f64,
}

impl HelloAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Connections currently waiting for the rest of a ClientHello.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Returns the ClientHello once `pkt` completes one.
    pub fn on_packet(&mut self, pkt: &Packet) -> Option<ClientHello> {
        if !pkt.is_tcp() || pkt.payload.is_empty() {
            return None;
        }
        let now = pkt.ts_secs();
        if now - self.last_gc > PENDING_TIMEOUT_SECS {
            self.pending.retain(|_, p| now - p.started <= PENDING_TIMEOUT_SECS);
            self.last_gc = now;
        }
        let key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port);
        if let Some(p) = self.pending.get_mut(&key) {
            let ahead = pkt.tcp_seq.wrapping_sub(p.next_seq) as i32;
            if ahead < 0 {
                return None; // retransmission of bytes we already have
            }
            if ahead > 0 || pkt.payload_missing > 0 {
                self.pending.remove(&key); // gap or cut by snaplen: cannot complete
                return None;
            }
            p.buf.extend_from_slice(&pkt.payload);
            p.next_seq = p.next_seq.wrapping_add(pkt.payload.len() as u32);
            return match parse_client_hello(&p.buf) {
                Parsed::Incomplete if p.buf.len() < MAX_HELLO_BYTES => None,
                Parsed::Hello(h) => {
                    self.pending.remove(&key);
                    Some(h)
                }
                _ => {
                    self.pending.remove(&key);
                    None
                }
            };
        }
        if pkt.payload_missing == 0
            && looks_like_handshake(&pkt.payload)
            && self.pending.len() < MAX_PENDING
            && parse_client_hello(&pkt.payload) == Parsed::Incomplete
        {
            let next_seq = pkt.tcp_seq.wrapping_add(pkt.payload.len() as u32);
            self.pending.insert(key, Pending { next_seq, buf: pkt.payload.clone(), started: now });
        }
        None
    }
}

// ------------------------------------------------------------- building

/// A browser-like ClientHello record, for synthetic traffic and tests.
/// `padding` adds a padding extension of that many bytes (browsers pad, and
/// post-quantum key shares make real ones 1.5-2 KiB).
pub fn build_client_hello(sni: Option<&str>, alpn: &[&[u8]], padding: usize) -> Vec<u8> {
    build_hello(sni, alpn, padding, false)
}

/// Like [`build_client_hello`], with an Encrypted Client Hello extension;
/// `sni` is then the outer, public name.
pub fn build_ech_client_hello(sni: Option<&str>, alpn: &[&[u8]], padding: usize) -> Vec<u8> {
    build_hello(sni, alpn, padding, true)
}

fn build_hello(sni: Option<&str>, alpn: &[&[u8]], padding: usize, ech: bool) -> Vec<u8> {
    let ciphers = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c];
    let mut exts = Vec::new();
    if let Some(name) = sni {
        exts.push(sni_ext(name));
    }
    exts.push((0x000a, u16_list(2, &[0x001d, 0x0017, 0x0018])));
    exts.push((EXT_SIG_ALGS, u16_list(2, &[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501])));
    if !alpn.is_empty() {
        exts.push(alpn_ext(alpn));
    }
    exts.push((EXT_SUPPORTED_VERSIONS, u16_list(1, &[0x0304, 0x0303])));
    exts.push((0x0033, vec![0, 0])); // key_share (empty list)
    if ech {
        // ECHClientHello (outer): HKDF-SHA256, AES-128-GCM, config 7, a
        // 32-byte encapsulated key and an encrypted inner ClientHello.
        let mut e = vec![0, 0x00, 0x01, 0x00, 0x01, 7, 0, 32];
        e.extend([0x5a; 32]);
        e.extend(200u16.to_be_bytes());
        e.extend([0xa5; 200]);
        exts.push((EXT_ECH, e));
    }
    if padding > 0 {
        exts.push((0x0015, vec![0; padding]));
    }
    hello(&ciphers, &exts)
}

/// Builds a TLS 1.3-style ClientHello record. `exts` are (type, data).
fn hello(ciphers: &[u16], exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend([7u8; 32]); // random
    body.push(32);
    body.extend([9u8; 32]); // session id
    body.extend(((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend(c.to_be_bytes());
    }
    body.extend([1, 0]); // compression: null
    let mut e = Vec::new();
    for (ty, data) in exts {
        e.extend(ty.to_be_bytes());
        e.extend((data.len() as u16).to_be_bytes());
        e.extend(data);
    }
    body.extend((e.len() as u16).to_be_bytes());
    body.extend(e);
    let mut hs = vec![CLIENT_HELLO];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    let mut rec = vec![HANDSHAKE, 3, 1];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

fn sni_ext(name: &str) -> (u16, Vec<u8>) {
    let mut entry = vec![0u8];
    entry.extend((name.len() as u16).to_be_bytes());
    entry.extend(name.as_bytes());
    let mut d = (entry.len() as u16).to_be_bytes().to_vec();
    d.extend(entry);
    (EXT_SNI, d)
}

fn alpn_ext(protos: &[&[u8]]) -> (u16, Vec<u8>) {
    let mut list = Vec::new();
    for p in protos {
        list.push(p.len() as u8);
        list.extend(*p);
    }
    let mut d = (list.len() as u16).to_be_bytes().to_vec();
    d.extend(list);
    (EXT_ALPN, d)
}

fn u16_list(len_bytes: usize, v: &[u16]) -> Vec<u8> {
    let n = v.len() * 2;
    let mut d = if len_bytes == 1 { vec![n as u8] } else { (n as u16).to_be_bytes().to_vec() };
    for x in v {
        d.extend(x.to_be_bytes());
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worked example from the JA4 specification.
    pub(crate) fn spec_example(sni: &str) -> Vec<u8> {
        let ciphers = [
            0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
            0x009d, 0x002f, 0x0035,
        ];
        let order = [
            0x1a1a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b,
            0xff01, 0x000b, 0x000a, 0x0015,
        ];
        let sig = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
        let exts: Vec<(u16, Vec<u8>)> = order
            .iter()
            .map(|&ty| match ty {
                EXT_SNI => sni_ext(sni),
                EXT_ALPN => alpn_ext(&[b"h2", b"http/1.1"]),
                EXT_SIG_ALGS => (ty, u16_list(2, &sig)),
                EXT_SUPPORTED_VERSIONS => (ty, u16_list(1, &[0x2a2a, 0x0304, 0x0303])),
                // Padding, as browsers send it: large enough to need two segments.
                0x0015 => (ty, vec![0; 1500]),
                _ => (ty, vec![]),
            })
            .collect();
        hello(&ciphers, &exts)
    }

    #[test]
    fn matches_the_specification_example() {
        let Parsed::Hello(h) = parse_client_hello(&spec_example("www.Example.com.")) else { panic!() };
        assert_eq!(h.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert_eq!(h.sni.as_deref(), Some("www.example.com"));
        assert_eq!(h.alpn, ["h2", "http/1.1"]);
        assert_eq!(h.version_name(), "1.3");
    }

    #[test]
    fn detects_encrypted_client_hello() {
        let plain = parse_client_hello(&build_client_hello(Some("a.example"), &[b"h2"], 0));
        let ech = parse_client_hello(&build_ech_client_hello(Some("cloudflare-ech.com"), &[b"h2"], 0));
        let (Parsed::Hello(plain), Parsed::Hello(ech)) = (plain, ech) else { panic!() };
        assert!(!plain.ech);
        assert!(ech.ech);
        assert_eq!(ech.sni.as_deref(), Some("cloudflare-ech.com"));
        // The extension counts towards JA4 like any other.
        assert_eq!(&plain.ja4[6..8], "06");
        assert_eq!(&ech.ja4[6..8], "07");
    }

    #[test]
    fn spec_rules_for_alpn_and_empty_lists() {
        let a = |alpn: &[u8]| ja4('t', 0x0303, &[0x1301], &[0x0010], Some(alpn), &[])[6..10].to_string();
        // Examples from the specification.
        for (alpn, want) in [
            (&[0xab][..], "ab"),
            (&[0x20], "20"),
            (&[0xab, 0xcd], "ad"),
            (&[0x20, 0x61], "21"),
            (&[0x30, 0xab], "3b"),
            (&[0x61, 0x20], "60"),
            (&[0x30, 0x31, 0xab, 0xcd], "3d"),
            (&[0x30, 0xab, 0xcd, 0x31], "01"),
            (b"h", "hh"),
            (b"http/1.1", "h1"),
        ] {
            assert_eq!(&a(alpn)[2..], want, "{alpn:02x?}");
        }
        assert_eq!(ja4('t', 0x0303, &[], &[], None, &[]), "t12i000000_000000000000_000000000000");
        // Without signature algorithms the hash has no trailing underscore part.
        let exts = [0x0005, 0x000a, 0x000b, 0x000d, 0x0012, 0x0015, 0x0017, 0x001b, 0x0023, 0x002b, 0x002d, 0x0033];
        let exts = [&exts[..], &[0x4469, 0xff01]].concat();
        assert!(ja4('t', 0x0304, &[0x1301], &exts, None, &[]).ends_with("_6d807ffa2a79"));
    }

    #[test]
    fn hello_split_over_records_and_truncation() {
        let full = spec_example("a.example");
        // Re-frame the handshake message as two records.
        let hs = &full[5..];
        let mut two = Vec::new();
        for part in [&hs[..40], &hs[40..]] {
            two.extend([HANDSHAKE, 3, 3]);
            two.extend((part.len() as u16).to_be_bytes());
            two.extend(part);
        }
        assert!(matches!(parse_client_hello(&two), Parsed::Hello(_)));
        for cut in [3, 5, 9, 40, 46, full.len() - 1] {
            assert_eq!(parse_client_hello(&full[..cut]), Parsed::Incomplete, "cut at {cut}");
        }
        assert_eq!(parse_client_hello(b"GET / HTTP/1.1\r\n"), Parsed::Invalid);
        // A ServerHello (type 2) is not a ClientHello.
        let mut server = full.clone();
        server[5] = 2;
        assert_eq!(parse_client_hello(&server), Parsed::Invalid);
    }

    #[test]
    fn malformed_lengths_never_panic() {
        let full = spec_example("a.example");
        for i in 5..full.len() {
            for v in [0x00, 0x01, 0x7f, 0xff] {
                let mut m = full.clone();
                m[i] = v;
                let _ = parse_client_hello(&m);
            }
        }
    }

    fn seg(seq: u32, payload: &[u8], t: f64) -> Packet {
        Packet {
            ts: ids_core::util::secs_to_ts(1_700_000_000.0 + t),
            src_ip: "192.168.1.20".parse().unwrap(),
            dst_ip: "203.0.113.5".parse().unwrap(),
            transport: crate::Transport::Tcp,
            src_port: 50_000,
            dst_port: 443,
            tcp_flags: crate::TcpFlags(crate::TcpFlags::ACK | crate::TcpFlags::PSH),
            tcp_seq: seq,
            ttl: 64,
            wire_len: 54 + payload.len(),
            payload: payload.to_vec(),
            payload_missing: 0,
            app: crate::AppLayer::None,
        }
    }

    #[test]
    fn assembler_joins_segments_in_order() {
        let full = spec_example("split.example");
        let (a, b) = full.split_at(1000);
        let mut asm = HelloAssembler::new();
        assert!(asm.on_packet(&seg(u32::MAX - 10, a, 0.0)).is_none()); // sequence numbers wrap
        assert_eq!(asm.pending(), 1);
        assert!(asm.on_packet(&seg(u32::MAX - 10, a, 0.1)).is_none(), "retransmission ignored");
        let h = asm.on_packet(&seg((u32::MAX - 10).wrapping_add(1000), b, 0.2)).expect("complete");
        assert_eq!(h.sni.as_deref(), Some("split.example"));
        assert_eq!(asm.pending(), 0);
    }

    #[test]
    fn assembler_drops_gaps_and_stale_connections() {
        let full = spec_example("gap.example");
        let mut asm = HelloAssembler::new();
        asm.on_packet(&seg(1, &full[..500], 0.0));
        assert!(asm.on_packet(&seg(1 + 600, &full[600..], 0.1)).is_none(), "gap");
        assert_eq!(asm.pending(), 0);
        asm.on_packet(&seg(1, &full[..500], 1.0));
        asm.on_packet(&seg(9, b"later", 30.0)); // later traffic triggers expiry
        assert_eq!(asm.pending(), 0);
    }
}

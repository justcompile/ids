//! QUIC Initial packets: the TLS ClientHello of HTTP/3 and other QUIC traffic.
//!
//! A QUIC client's first packets are encrypted, but with keys derived from
//! the connection ID in the packet header (RFC 9001 §5.2), so that any
//! observer can read them. That makes the ClientHello, and with it the
//! server name and JA4 fingerprint, as visible as in TLS over TCP. Browsers
//! often spread the ClientHello over several CRYPTO frames, out of order and
//! across more than one packet, so [`InitialAssembler`] collects them per
//! connection.

use crate::packet::{Packet, Transport};
use crate::tls::{self, ClientHello, Parsed, MAX_HELLO_BYTES};
use aws_lc_rs::aead::quic::{HeaderProtectionKey, AES_128};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use aws_lc_rs::hkdf::{self, Prk, Salt, HKDF_SHA256};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

pub const VERSION_1: u32 = 0x0000_0001;
pub const VERSION_2: u32 = 0x6b33_43cf;
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f,
    0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e,
    0xd9,
];
/// Clients must pad datagrams carrying Initial packets to this size
/// (RFC 9000 §14.1), which cheaply rules out most other UDP traffic.
pub const MIN_INITIAL_DATAGRAM: usize = 1200;
const MAX_CID: usize = 20;
const MAX_PENDING: usize = 4096;
const PENDING_TIMEOUT_SECS: f64 = 10.0;

const FRAME_PADDING: u64 = 0x00;
const FRAME_PING: u64 = 0x01;
const FRAME_ACK: u64 = 0x02;
const FRAME_ACK_ECN: u64 = 0x03;
const FRAME_CRYPTO: u64 = 0x06;
const FRAME_CLOSE: u64 = 0x1c;

/// Data from the client Initial packets of one datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Initial {
    pub version: u32,
    /// The connection ID the keys were derived from.
    pub key_cid: Vec<u8>,
    /// CRYPTO frames: (offset, data).
    pub crypto: Vec<(u64, Vec<u8>)>,
}

/// True if `datagram` starts with a QUIC v1 or v2 Initial packet header.
pub fn looks_like_initial(datagram: &[u8]) -> bool {
    let [first, v0, v1, v2, v3, ..] = *datagram else { return false };
    let version = u32::from_be_bytes([v0, v1, v2, v3]);
    first & 0xc0 == 0xc0 && initial_type(version) == Some((first >> 4) & 3)
}

/// The long-header packet type that means Initial in this version.
fn initial_type(version: u32) -> Option<u8> {
    match version {
        VERSION_1 => Some(0),
        VERSION_2 => Some(1),
        _ => None,
    }
}

// --------------------------------------------------------------- keys

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label from TLS 1.3 (RFC 8446 §7.1), with an empty context.
fn expand_label(prk: &Prk, label: &str, len: usize) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let info: [&[u8]; 4] = [&(len as u16).to_be_bytes(), &[full.len() as u8], full.as_bytes(), &[0]];
    let mut out = vec![0; len];
    prk.expand(&info, Len(len)).and_then(|okm| okm.fill(&mut out)).expect("valid HKDF length");
    out
}

/// Client Initial secret's key, IV and header protection key (raw bytes).
fn client_key_material(version: u32, cid: &[u8]) -> ([u8; 16], [u8; 12], [u8; 16]) {
    let (salt, prefix) = if version == VERSION_2 { (&SALT_V2, "quicv2") } else { (&SALT_V1, "quic") };
    let initial = Salt::new(HKDF_SHA256, salt).extract(cid);
    let secret = expand_label(&initial, "client in", 32);
    let client = Prk::new_less_safe(HKDF_SHA256, &secret);
    let mut key = [0; 16];
    let mut iv = [0; 12];
    let mut hp = [0; 16];
    key.copy_from_slice(&expand_label(&client, &format!("{prefix} key"), 16));
    iv.copy_from_slice(&expand_label(&client, &format!("{prefix} iv"), 12));
    hp.copy_from_slice(&expand_label(&client, &format!("{prefix} hp"), 16));
    (key, iv, hp)
}

struct Keys {
    aead: LessSafeKey,
    iv: [u8; 12],
    hp: HeaderProtectionKey,
}

impl Keys {
    fn client(version: u32, cid: &[u8]) -> Keys {
        let (key, iv, hp) = client_key_material(version, cid);
        Keys {
            aead: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).expect("16-byte key")),
            iv,
            hp: HeaderProtectionKey::new(&AES_128, &hp).expect("16-byte key"),
        }
    }

    fn nonce(&self, pn: u64) -> Nonce {
        let mut n = self.iv;
        for (b, p) in n[4..].iter_mut().zip(pn.to_be_bytes()) {
            *b ^= p;
        }
        Nonce::assume_unique_for_key(n)
    }
}

// ------------------------------------------------------------- parsing

/// QUIC variable-length integer (RFC 9000 §16).
fn varint(r: &mut &[u8]) -> Option<u64> {
    let first = *r.first()?;
    let len = 1usize << (first >> 6);
    let bytes = r.get(..len)?;
    let v = bytes[1..].iter().fold(u64::from(first & 0x3f), |v, b| v << 8 | u64::from(*b));
    *r = &r[len..];
    Some(v)
}

fn take<'a>(r: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let b = r.get(..n)?;
    *r = &r[n..];
    Some(b)
}

/// One long-header packet's layout within a datagram.
struct LongHeader<'a> {
    version: u32,
    first: u8,
    dcid: &'a [u8],
    /// Offset of the packet number within the packet.
    pn_offset: usize,
    /// The whole packet, header included.
    packet: &'a [u8],
}

/// Splits the next long-header packet off `rest`. Returns None for short
/// headers (which end coalescing), unknown versions and malformed lengths.
fn next_long_header<'a>(rest: &mut &'a [u8]) -> Option<LongHeader<'a>> {
    let start = *rest;
    let mut r = *rest;
    let first = *take(&mut r, 1)?.first()?;
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes(take(&mut r, 4)?.try_into().ok()?);
    let ty = initial_type(version)?;
    let dcid_len = usize::from(*take(&mut r, 1)?.first()?);
    if dcid_len > MAX_CID {
        return None;
    }
    let dcid = take(&mut r, dcid_len)?;
    let scid_len = usize::from(*take(&mut r, 1)?.first()?);
    if scid_len > MAX_CID {
        return None;
    }
    take(&mut r, scid_len)?;
    let packet_type = (first >> 4) & 3;
    // Retry (type 3 in v1, 0 in v2) has no length field and ends the datagram.
    let retry = if version == VERSION_2 { 0 } else { 3 };
    if packet_type == retry {
        return None;
    }
    if packet_type == ty {
        let token_len = usize::try_from(varint(&mut r)?).ok()?;
        take(&mut r, token_len)?;
    }
    let len = usize::try_from(varint(&mut r)?).ok()?;
    let pn_offset = start.len() - r.len();
    let end = pn_offset.checked_add(len)?;
    let packet = start.get(..end)?;
    *rest = &start[end..];
    Some(LongHeader { version, first, dcid, pn_offset, packet })
}

/// Removes header protection and decrypts one Initial packet, returning
/// its frames.
fn open_packet(h: &LongHeader, keys: &Keys) -> Option<Vec<u8>> {
    // The sample starts 4 bytes after the packet number's start (RFC 9001 §5.4.2).
    let sample = h.packet.get(h.pn_offset + 4..h.pn_offset + 20)?;
    let mask = keys.hp.new_mask(sample).ok()?;
    let first = h.first ^ (mask[0] & 0x0f);
    let pn_len = usize::from(first & 3) + 1;
    let mut header = h.packet[..h.pn_offset + pn_len].to_vec();
    header[0] = first;
    let mut pn = 0u64;
    for (i, m) in mask[1..=pn_len].iter().enumerate() {
        let b = &mut header[h.pn_offset + i];
        *b ^= m;
        pn = pn << 8 | u64::from(*b);
    }
    // Initial packet numbers start at 0 and stay small, so the truncated
    // number is the full one.
    let mut payload = h.packet[h.pn_offset + pn_len..].to_vec();
    let plain = keys.aead.open_in_place(keys.nonce(pn), Aad::from(&header), &mut payload).ok()?;
    Some(plain.to_vec())
}

/// Reads the CRYPTO frames from a decrypted Initial payload. Stops at the
/// first frame type that cannot appear in a client Initial.
fn crypto_frames(mut p: &[u8], out: &mut Vec<(u64, Vec<u8>)>) {
    while !p.is_empty() {
        let Some(ty) = varint(&mut p) else { return };
        let ok = match ty {
            FRAME_PADDING | FRAME_PING => Some(()),
            FRAME_ACK | FRAME_ACK_ECN => (|| {
                varint(&mut p)?; // largest acknowledged
                varint(&mut p)?; // delay
                let ranges = varint(&mut p)?;
                varint(&mut p)?; // first range
                for _ in 0..ranges {
                    varint(&mut p)?;
                    varint(&mut p)?;
                }
                if ty == FRAME_ACK_ECN {
                    for _ in 0..3 {
                        varint(&mut p)?;
                    }
                }
                Some(())
            })(),
            FRAME_CRYPTO => (|| {
                let offset = varint(&mut p)?;
                let len = usize::try_from(varint(&mut p)?).ok()?;
                out.push((offset, take(&mut p, len)?.to_vec()));
                Some(())
            })(),
            FRAME_CLOSE => (|| {
                varint(&mut p)?; // error code
                varint(&mut p)?; // frame type
                let len = usize::try_from(varint(&mut p)?).ok()?;
                take(&mut p, len).map(|_| ())
            })(),
            _ => None,
        };
        if ok.is_none() {
            return;
        }
    }
}

/// Decrypts the client Initial packets in a UDP datagram. Keys come from
/// `key_cid` when given (a client keeps using its first connection ID's keys
/// after the server picks a new one), else from each packet's own header.
/// Returns None if nothing decrypts, which is the case for server packets.
pub fn open_client_initials(datagram: &[u8], key_cid: Option<&[u8]>) -> Option<Initial> {
    let mut rest = datagram;
    let mut found: Option<Initial> = None;
    let mut keys: Option<(u32, Vec<u8>, Keys)> = None;
    while let Some(h) = next_long_header(&mut rest) {
        if initial_type(h.version) != Some((h.first >> 4) & 3) {
            continue; // 0-RTT or Handshake packet coalesced after the Initial
        }
        let cid = key_cid.unwrap_or(h.dcid);
        if !keys.as_ref().is_some_and(|(v, c, _)| *v == h.version && c == cid) {
            keys = Some((h.version, cid.to_vec(), Keys::client(h.version, cid)));
        }
        let (_, _, k) = keys.as_ref().expect("set above");
        let Some(plain) = open_packet(&h, k) else { continue };
        let init =
            found.get_or_insert_with(|| Initial { version: h.version, key_cid: cid.to_vec(), crypto: Vec::new() });
        crypto_frames(&plain, &mut init.crypto);
    }
    found
}

// ------------------------------------------------------------ reassembly

type ConnKey = (IpAddr, u16, IpAddr, u16);

struct Conn {
    key_cid: Vec<u8>,
    frags: BTreeMap<u64, Vec<u8>>,
    stored: usize,
    started: f64,
    /// The ClientHello was read (or could not be): ignore later Initials.
    done: bool,
}

impl Conn {
    /// The CRYPTO stream's bytes contiguous from offset 0.
    fn contiguous(&self) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        for (&off, data) in &self.frags {
            let off = off as usize; // bounded by MAX_HELLO_BYTES on insert
            if off > buf.len() {
                break;
            }
            if off + data.len() > buf.len() {
                buf.extend_from_slice(&data[buf.len() - off..]);
            }
        }
        buf
    }
}

/// Collects CRYPTO frames from client Initial packets until a connection's
/// ClientHello is complete. Feed it every UDP packet whose application layer
/// was not already recognised.
#[derive(Default)]
pub struct InitialAssembler {
    conns: HashMap<ConnKey, Conn>,
    last_gc: f64,
}

impl InitialAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Connections being tracked (complete ones are kept briefly to ignore
    /// retransmissions).
    pub fn tracked(&self) -> usize {
        self.conns.len()
    }

    /// Returns the ClientHello once `pkt` completes one.
    pub fn on_packet(&mut self, pkt: &Packet) -> Option<ClientHello> {
        if pkt.transport != Transport::Udp
            || pkt.payload_missing > 0
            || pkt.payload.len() < MIN_INITIAL_DATAGRAM
            || !looks_like_initial(&pkt.payload)
        {
            return None;
        }
        let now = pkt.ts_secs();
        if now - self.last_gc > PENDING_TIMEOUT_SECS {
            self.conns.retain(|_, c| now - c.started <= PENDING_TIMEOUT_SECS);
            self.last_gc = now;
        }
        let key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port);
        // The server's Initials, sent back to a client we are tracking.
        if self.conns.contains_key(&(pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port)) {
            return None;
        }
        let known_cid = match self.conns.get(&key) {
            Some(c) if c.done => return None,
            Some(c) => Some(c.key_cid.clone()),
            None if self.conns.len() >= MAX_PENDING => return None,
            None => None,
        };
        let init = open_client_initials(&pkt.payload, known_cid.as_deref())
            .or_else(|| known_cid.as_ref().and_then(|_| open_client_initials(&pkt.payload, None)))?;
        let conn = self.conns.entry(key).or_insert_with(|| Conn {
            key_cid: init.key_cid.clone(),
            frags: BTreeMap::new(),
            stored: 0,
            started: now,
            done: false,
        });
        for (off, data) in init.crypto {
            let end = off.saturating_add(data.len() as u64);
            if end > MAX_HELLO_BYTES as u64 || conn.stored + data.len() > 2 * MAX_HELLO_BYTES {
                conn.done = true;
                return None;
            }
            conn.stored += data.len();
            let slot = conn.frags.entry(off).or_default();
            if data.len() > slot.len() {
                *slot = data;
            }
        }
        match tls::parse_handshake(&conn.contiguous(), 'q') {
            Parsed::Incomplete => None,
            Parsed::Hello(h) => {
                conn.done = true;
                Some(h)
            }
            Parsed::Invalid => {
                conn.done = true;
                None
            }
        }
    }
}

// -------------------------------------------------------------- building

/// A CRYPTO frame carrying `data` at `offset`.
pub fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut f = vec![FRAME_CRYPTO as u8];
    put_varint(&mut f, offset);
    put_varint(&mut f, data.len() as u64);
    f.extend_from_slice(data);
    f
}

fn put_varint(out: &mut Vec<u8>, v: u64) {
    match v {
        0..=0x3f => out.push(v as u8),
        0x40..=0x3fff => out.extend((v as u16 | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => out.extend((v as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend((v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// A protected client Initial packet carrying `frames`, padded to fill a
/// minimum-size datagram; for synthetic traffic and tests.
pub fn build_client_initial(version: u32, dcid: &[u8], scid: &[u8], pn: u32, frames: &[u8]) -> Vec<u8> {
    let ty = initial_type(version).expect("QUIC v1 or v2");
    let mut header = vec![0xc0 | ty << 4 | 0x03]; // 4-byte packet number
    header.extend(version.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend(dcid);
    header.push(scid.len() as u8);
    header.extend(scid);
    header.push(0); // no token
                    // Header + 2-byte length + 4-byte packet number + payload + 16-byte tag.
    let fixed = header.len() + 2 + 4 + 16;
    let mut payload = frames.to_vec();
    payload.resize(payload.len().max(MIN_INITIAL_DATAGRAM.saturating_sub(fixed)), 0); // PADDING frames
    put_varint_2(&mut header, (4 + payload.len() + 16) as u16);
    let pn_offset = header.len();
    header.extend(pn.to_be_bytes());

    let keys = Keys::client(version, dcid);
    keys.aead.seal_in_place_append_tag(keys.nonce(u64::from(pn)), Aad::from(&header), &mut payload).expect("seal");
    let mask = keys.hp.new_mask(&payload[..16]).expect("16-byte sample");
    header[0] ^= mask[0] & 0x0f;
    for i in 0..4 {
        header[pn_offset + i] ^= mask[1 + i];
    }
    header.extend(payload);
    header
}

fn put_varint_2(out: &mut Vec<u8>, v: u16) {
    out.extend((v | 0x4000).to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    const RFC_DCID: &str = "8394c8f03e515708";

    #[test]
    fn derives_the_rfc_9001_and_9369_keys() {
        let (key, iv, hp) = client_key_material(VERSION_1, &unhex(RFC_DCID));
        assert_eq!(key.to_vec(), unhex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(iv.to_vec(), unhex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(hp.to_vec(), unhex("9f50449e04a0e810283a1e9933adedd2"));
        let (key, iv, hp) = client_key_material(VERSION_2, &unhex(RFC_DCID));
        assert_eq!(key.to_vec(), unhex("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(iv.to_vec(), unhex("91f73e2351d8fa91660e909f"));
        assert_eq!(hp.to_vec(), unhex("45b95e15235d6f45a6b19cbcb0294ba9"));
    }

    /// The client Initial examples from RFC 9001 (v1) and RFC 9369 (v2),
    /// appendix A.2: the same ClientHello for example.com.
    #[test]
    fn decrypts_the_rfc_client_initials() {
        for (name, hex, version) in [("v1", RFC9001_INITIAL, VERSION_1), ("v2", RFC9369_INITIAL, VERSION_2)] {
            let pkt = unhex(hex);
            assert_eq!(pkt.len(), 1200);
            assert!(looks_like_initial(&pkt), "{name}");
            let init = open_client_initials(&pkt, None).expect(name);
            assert_eq!(init.version, version);
            assert_eq!(init.crypto.len(), 1, "{name}");
            let (off, data) = &init.crypto[0];
            assert_eq!((*off, data.len()), (0, 241), "{name}");
            let Parsed::Hello(h) = tls::parse_handshake(data, 'q') else { panic!("{name}") };
            assert_eq!(h.sni.as_deref(), Some("example.com"));
            assert_eq!(h.alpn, ["alpn"]);
            // 2 cipher suites (1301, 1302), 11 extensions, ALPN "alpn".
            assert!(h.ja4.starts_with("q13d0211an_"), "{name}: {}", h.ja4);
        }
        // Wrong keys (as for a server's packet) decrypt nothing.
        assert!(open_client_initials(&unhex(RFC9001_INITIAL), Some(&[1, 2, 3, 4, 5, 6, 7, 8])).is_none());
    }

    fn hello() -> Vec<u8> {
        // The handshake message without its TLS record header.
        tls::build_client_hello(Some("quic.example"), &[b"h3"], 1_600)[5..].to_vec()
    }

    fn datagram(src_port: u16, dst_port: u16, payload: Vec<u8>, t: f64) -> Packet {
        let (c, s) = ("192.168.1.20".parse().unwrap(), "203.0.113.5".parse().unwrap());
        let (src_ip, dst_ip) = if dst_port == 443 { (c, s) } else { (s, c) };
        Packet {
            ts: ids_core::util::secs_to_ts(1_700_000_000.0 + t),
            src_ip,
            dst_ip,
            transport: Transport::Udp,
            src_port,
            dst_port,
            tcp_flags: crate::TcpFlags::default(),
            tcp_seq: 0,
            ttl: 64,
            wire_len: 42 + payload.len(),
            payload,
            payload_missing: 0,
            app: crate::AppLayer::None,
        }
    }

    #[test]
    fn round_trips_and_reassembles_shuffled_frames_over_two_packets() {
        let ch = hello();
        assert!(ch.len() > 1200, "needs two packets");
        let dcid = [0xab; 8];
        // Chrome-style: chunks out of order, split over two Initials.
        let (a, b, c) = (&ch[..500], &ch[500..1000], &ch[1000..]);
        let first = [crypto_frame(500, b), vec![FRAME_PING as u8], crypto_frame(0, a)].concat();
        let second = crypto_frame(1000, c);
        for version in [VERSION_1, VERSION_2] {
            let p1 = build_client_initial(version, &dcid, &[1, 2, 3], 0, &first);
            let p2 = build_client_initial(version, &dcid, &[1, 2, 3], 1, &second);
            assert!(p1.len() >= MIN_INITIAL_DATAGRAM);
            let init = open_client_initials(&p1, None).unwrap();
            assert_eq!(init.crypto, vec![(500, b.to_vec()), (0, a.to_vec())]);

            let mut asm = InitialAssembler::new();
            assert!(asm.on_packet(&datagram(50_000, 443, p1.clone(), 0.0)).is_none());
            // The server's reply is not decrypted as a client packet.
            assert!(asm.on_packet(&datagram(443, 50_000, p1.clone(), 0.01)).is_none());
            let h = asm.on_packet(&datagram(50_000, 443, p2.clone(), 0.02)).expect("complete");
            assert_eq!(h.sni.as_deref(), Some("quic.example"));
            assert!(h.ja4.starts_with("q13d"), "{}", h.ja4);
            assert_eq!(h.alpn, ["h3"]);
            // A retransmission does not report the same ClientHello again.
            assert!(asm.on_packet(&datagram(50_000, 443, p2, 0.5)).is_none());
            assert_eq!(asm.tracked(), 1);
        }
    }

    #[test]
    fn same_fingerprint_as_tls_except_the_protocol() {
        let ch = hello();
        let Parsed::Hello(q) = tls::parse_handshake(&ch, 'q') else { panic!() };
        let Parsed::Hello(t) = tls::parse_client_hello(&tls::build_client_hello(Some("quic.example"), &[b"h3"], 1_600))
        else {
            panic!()
        };
        assert_eq!(q.ja4[1..], t.ja4[1..]);
    }

    #[test]
    fn ignores_what_it_cannot_use() {
        let ch = hello();
        let p = build_client_initial(VERSION_1, &[7; 8], &[], 0, &crypto_frame(0, &ch[..900]));
        let mut asm = InitialAssembler::new();
        // Cut by the snaplen.
        let mut cut = datagram(50_000, 443, p[..600].to_vec(), 0.0);
        cut.payload_missing = p.len() - 600;
        assert!(asm.on_packet(&cut).is_none());
        // Too small to be a client Initial, or not QUIC at all.
        assert!(asm.on_packet(&datagram(50_000, 443, p[..1100].to_vec(), 0.0)).is_none());
        assert!(asm.on_packet(&datagram(50_000, 443, vec![0x40; 1300], 0.0)).is_none());
        // Damaged in transit: fails authentication.
        let mut bad = p.clone();
        bad[700] ^= 1;
        assert!(asm.on_packet(&datagram(50_000, 443, bad, 0.0)).is_none());
        assert_eq!(asm.tracked(), 0);
        // A CRYPTO frame far beyond any real ClientHello gives up on the connection.
        let huge = build_client_initial(VERSION_1, &[7; 8], &[], 0, &crypto_frame(1 << 30, b"x"));
        assert!(asm.on_packet(&datagram(50_001, 443, huge, 0.0)).is_none());
        // Incomplete connections expire.
        asm.on_packet(&datagram(50_002, 443, p, 1.0));
        assert_eq!(asm.tracked(), 2);
        let other = build_client_initial(VERSION_1, &[9; 8], &[], 0, &crypto_frame(0, &ch[..10]));
        asm.on_packet(&datagram(50_003, 443, other, 30.0));
        assert_eq!(asm.tracked(), 1);
    }

    #[test]
    fn varints() {
        for v in [0u64, 37, 63, 64, 15_293, 16_383, 16_384, 494_878_333, (1 << 30) - 1, 1 << 30, (1 << 62) - 1] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            let mut r = &b[..];
            assert_eq!(varint(&mut r), Some(v));
            assert!(r.is_empty());
        }
        // Examples from RFC 9000 appendix A.1.
        assert_eq!(varint(&mut &unhex("c2197c5eff14e88c")[..]), Some(151_288_809_941_952_652));
        assert_eq!(varint(&mut &unhex("9d7f3e7d")[..]), Some(494_878_333));
        assert_eq!(varint(&mut &unhex("7bbd")[..]), Some(15_293));
        assert_eq!(varint(&mut &unhex("25")[..]), Some(37));
        assert_eq!(varint(&mut &unhex("9d7f")[..]), None);
    }

    #[test]
    fn malformed_packets_never_panic() {
        let p = unhex(RFC9001_INITIAL);
        for i in 0..64 {
            for v in [0x00, 0x14, 0x15, 0x3f, 0x40, 0x7f, 0xff] {
                let mut m = p.clone();
                m[i] = v;
                let _ = open_client_initials(&m, None);
                let _ = open_client_initials(&m[..i], None);
            }
        }
    }

    /// RFC 9001, appendix A.2.
    const RFC9001_INITIAL: &str = "
        c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c
        0bab7df5976d27cd449f63300099f3991c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c
        8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89
        eac2308249a02252155e2347b63d58c5457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208
        4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e
        610ac8b7ec3faf6ad760b7bad1db4ba3485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db
        059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c7b4378e846d29f37ed7b4ea9ec5d82e7
        961b7f25a9323851f681d582363aa5f89937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556
        be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c7468449a13d8e3b95811a198f3491de3e7
        fe942b330407abf82a4ed7c1b311663ac69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00
        f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632291d6a418211cc2962e20fe47feb3edf
        330f2c603a9d48c0fcb5699dbfe5896425c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd
        14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ffef132eef2fa09346aee33c28eb130ff2
        8f5b766953334113211996d20011a198e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd
        c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73203a4a13e96f5432ec0fd4a1ee65accd
        d5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e
        fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03adea2e1fbc5aa463d08ca19896d2bf59a07
        1b851e6c239052172f296bfb5e72404790a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2
        162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f440591f355e12d439ff150aab7613499d
        bd49adabc8676eef023b15b65bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e
        8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbbe2e30ecadd220723
        c8c0aea8078cdfcb3868263ff8f0940054da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab
        760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9f96f3ca9ec1dde434da7d2d392b905dd
        f3d1f9af93d1af5950bd493f5aa731b4056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064
        7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44860018ab0856972e194cd934
    ";

    /// RFC 9369, appendix A.2.
    const RFC9369_INITIAL: &str = "
        d76b3343cf088394c8f03e5157080000449ea0c95e82ffe67b6abcdb4298b485dd04de806071bf03dceebfa162e75d6c
        96058bdbfb127cdfcbf903388e99ad049f9a3dd4425ae4d0992cfff18ecf0fdb5a842d09747052f17ac2053d21f57c5d
        250f2c4f0e0202b70785b7946e992e58a59ac52dea6774d4f03b55545243cf1a12834e3f249a78d395e0d18f4d766004
        f1a2674802a747eaa901c3f10cda5500cb9122faa9f1df66c392079a1b40f0de1c6054196a11cbea40afb6ef5253cd68
        18f6625efce3b6def6ba7e4b37a40f7732e093daa7d52190935b8da58976ff3312ae50b187c1433c0f028edcc4c2838b
        6a9bfc226ca4b4530e7a4ccee1bfa2a3d396ae5a3fb512384b2fdd851f784a65e03f2c4fbe11a53c7777c023462239dd
        6f7521a3f6c7d5dd3ec9b3f233773d4b46d23cc375eb198c63301c21801f6520bcfb7966fc49b393f0061d974a2706df
        8c4a9449f11d7f3d2dcbb90c6b877045636e7c0c0fe4eb0f697545460c806910d2c355f1d253bc9d2452aaa549e27a1f
        ac7cf4ed77f322e8fa894b6a83810a34b361901751a6f5eb65a0326e07de7c1216ccce2d0193f958bb3850a833f7ae43
        2b65bc5a53975c155aa4bcb4f7b2c4e54df16efaf6ddea94e2c50b4cd1dfe06017e0e9d02900cffe1935e0491d77ffb4
        fdf85290fdd893d577b1131a610ef6a5c32b2ee0293617a37cbb08b847741c3b8017c25ca9052ca1079d8b78aebd4787
        6d330a30f6a8c6d61dd1ab5589329de714d19d61370f8149748c72f132f0fc99f34d766c6938597040d8f9e2bb522ff9
        9c63a344d6a2ae8aa8e51b7b90a4a806105fcbca31506c446151adfeceb51b91abfe43960977c87471cf9ad4074d30e1
        0d6a7f03c63bd5d4317f68ff325ba3bd80bf4dc8b52a0ba031758022eb025cdd770b44d6d6cf0670f4e990b22347a7db
        848265e3e5eb72dfe8299ad7481a408322cac55786e52f633b2fb6b614eaed18d703dd84045a274ae8bfa73379661388
        d6991fe39b0d93debb41700b41f90a15c4d526250235ddcd6776fc77bc97e7a417ebcb31600d01e57f32162a8560cacc
        7e27a096d37a1a86952ec71bd89a3e9a30a2a26162984d7740f81193e8238e61f6b5b984d4d3dfa033c1bb7e4f0037fe
        bf406d91c0dccf32acf423cfa1e7071010d3f270121b493ce85054ef58bada42310138fe081adb04e2bd901f2f13458b
        3d6758158197107c14ebb193230cd1157380aa79cae1374a7c1e5bbcb80ee23e06ebfde206bfb0fcbc0edc4ebec30966
        1bdd908d532eb0c6adc38b7ca7331dce8dfce39ab71e7c32d318d136b6100671a1ae6a6600e3899f31f0eed19e3417d1
        34b90c9058f8632c798d4490da4987307cba922d61c39805d072b589bd52fdf1e86215c2d54e6670e07383a27bbffb5a
        ddf47d66aa85a0c6f9f32e59d85a44dd5d3b22dc2be80919b490437ae4f36a0ae55edf1d0b5cb4e9a3ecabee93dfc6e3
        8d209d0fa6536d27a5d6fbb17641cde27525d61093f1b28072d111b2b4ae5f89d5974ee12e5cf7d5da4d6a31123041f3
        3e61407e76cffcdcfd7e19ba58cf4b536f4c4938ae79324dc402894b44faf8afbab35282ab659d13c93f70412e85cb19
        9a37ddec600545473cfb5a05e08d0b209973b2172b4d21fb69745a262ccde96ba18b2faa745b6fe189cf772a9f84cbfc
    ";
}

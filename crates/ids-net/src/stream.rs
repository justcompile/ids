//! Puts TCP segments back in order and hands out the bytes around each
//! *join* between two of them, so that a pattern split over several segments
//! can be found (see [`Join`]). HTTP requests and TLS ClientHellos are
//! collected whole.
//!
//! Only a short tail of each stream and the current request are kept. Segments
//! that arrive early are held until the gap before them is filled; a gap that
//! never fills (the capture lost a packet) is skipped once too much is held.
//! Where segments overlap, the bytes that arrived first count.
//!
//! Streams live as long as their flow: the engine calls
//! [`remove`](StreamTable::remove) when the flow table drops one. On top of
//! that, all streams together have a memory limit.

use crate::flow::FlowKey;
use crate::http::{Request, RequestReader};
use crate::packet::{Packet, TcpFlags};
use crate::tls::{could_start, ClientHello, HelloReader};
use std::collections::HashMap;

/// Bytes kept on each side of a join.
pub const JOIN_BYTES: usize = 512;
/// Early segments held per direction, counting [`HELD_COST`] for each.
const MAX_HELD: usize = 32 * 1024;
/// Memory for all streams together.
pub const MAX_BYTES: usize = 64 * 1024 * 1024;
/// A segment this far behind is not a retransmission: we lost our place.
const RESYNC: i32 = -(1 << 20);

/// Approximate memory for a stream and for a held segment besides their data.
const STREAM_COST: usize = 400;
const HELD_COST: usize = 64;

/// The end of a stream so far, followed by the start of its next segment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Join {
    /// Up to [`JOIN_BYTES`] from each side, after `from` bytes of context.
    pub data: Vec<u8>,
    /// Searches start here. It is 1 when the stream has earlier bytes that
    /// are no longer kept, so that `^` does not match in mid-stream.
    pub from: usize,
    /// Where the new segment starts in `data`.
    pub at: usize,
    /// Full length of the stream before the segment, and of the segment.
    pub before: usize,
    pub added: usize,
}

/// What a packet completes.
#[derive(Debug, Default)]
pub struct Found {
    /// None for the first segment, one for the next in order, several when a
    /// gap is filled.
    pub joins: Vec<Join>,
    /// HTTP requests that no single segment showed whole.
    pub requests: Vec<Request>,
    /// A TLS ClientHello that no single segment showed whole.
    pub hello: Option<ClientHello>,
    pub conflict: Option<Conflict>,
}

/// Bytes that were sent again, but differently. No working sender does this;
/// it is a way to show an IDS something other than what the target reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    /// What arrived first and what arrived later, from a little before the
    /// first difference.
    pub first: Vec<u8>,
    pub again: Vec<u8>,
}

impl Conflict {
    /// Compares two versions of the same bytes.
    fn between(first: &[u8], again: &[u8]) -> Option<Conflict> {
        const BEFORE: usize = 16;
        const LENGTH: usize = 80;
        let differs = first.iter().zip(again).position(|(a, b)| a != b)?;
        let excerpt = |v: &[u8]| v[differs.saturating_sub(BEFORE)..].iter().take(LENGTH).copied().collect();
        Some(Conflict { first: excerpt(first), again: excerpt(again) })
    }
}

/// Follows the record headers of a TLS connection.
#[derive(Debug, Default)]
struct Records {
    header: [u8; 5],
    have: usize,
    /// Bytes left in the current record.
    left: usize,
}

impl Records {
    /// False once the stream is not a sequence of TLS records.
    fn advance(&mut self, mut data: &[u8]) -> bool {
        while !data.is_empty() {
            if self.left > 0 {
                let n = self.left.min(data.len());
                self.left -= n;
                data = &data[n..];
                continue;
            }
            self.header[self.have] = data[0];
            self.have += 1;
            data = &data[1..];
            if self.have == self.header.len() {
                let [kind, major, _, hi, lo] = self.header;
                self.have = 0;
                self.left = usize::from(u16::from_be_bytes([hi, lo]));
                if !(20..=24).contains(&kind) || major != 3 || self.left > 16 * 1024 + 2048 {
                    return false;
                }
            }
        }
        true
    }
}

#[derive(Debug)]
struct Held {
    seq: u32,
    data: Vec<u8>,
    missing: usize,
}

impl Held {
    fn cost(&self) -> usize {
        self.data.len() + HELD_COST
    }
}

/// One direction of a connection.
#[derive(Debug, Default)]
struct Direction {
    /// Next sequence number expected; `None` before the first data.
    next: Option<u32>,
    /// The last bytes in order: up to [`JOIN_BYTES`], and one more for
    /// context if there were more (`Join::from`).
    tail: Vec<u8>,
    /// Bytes since the start, or since we lost our place.
    total: usize,
    /// Segments that arrived early, in stream order.
    held: Vec<Held>,
    held_cost: usize,
    /// Set while everything sent has been TLS records.
    tls: Option<Records>,
    http: RequestReader,
    hello: HelloReader,
}

impl Direction {
    fn cost(&self) -> usize {
        self.tail.capacity() + self.held_cost + self.http.cost() + self.hello.cost()
    }

    /// Takes a segment in any order. `skip` leaves out joins (encrypted).
    fn segment(&mut self, seq: u32, start: Option<u32>, data: &[u8], missing: usize, skip: bool, out: &mut Found) {
        let next = match self.next {
            Some(n) if ahead(seq, n) >= RESYNC => n,
            Some(_) => {
                self.restart(seq, out);
                seq
            }
            // The first data we see may not be the first that was sent.
            None => match start {
                Some(s) if (0..=MAX_HELD as i32).contains(&ahead(seq, s)) => s,
                _ => seq,
            },
        };
        if self.next.is_none() {
            self.next = Some(next);
        }
        if ahead(seq, next) <= 0 {
            self.append(seq, data, missing, skip, out);
        } else {
            self.hold(Held { seq, data: data.to_vec(), missing }, next, out);
        }
        self.release(skip, out);
        while self.held_cost > MAX_HELD {
            let first = self.held[0].seq;
            self.lose_place(first, out);
            self.release(skip, out);
        }
    }

    /// Keeps an early segment, unless all of it is held already.
    fn hold(&mut self, new: Held, next: u32, out: &mut Found) {
        let pos = self.held.partition_point(|h| ahead(h.seq, next) <= ahead(new.seq, next));
        let same = pos.checked_sub(1).map(|i| &self.held[i]).filter(|h| h.seq == new.seq);
        if let Some(h) = same.filter(|h| h.data.len() >= new.data.len()) {
            out.conflict = out.conflict.take().or_else(|| Conflict::between(&h.data, &new.data));
            return;
        }
        self.held_cost += new.cost();
        self.held.insert(pos, new);
    }

    /// Appends the held segments that now follow on.
    fn release(&mut self, skip: bool, out: &mut Found) {
        while let (Some(h), Some(next)) = (self.held.first(), self.next) {
            if ahead(h.seq, next) > 0 {
                return;
            }
            let h = self.held.remove(0);
            self.held_cost -= h.cost();
            self.append(h.seq, &h.data, h.missing, skip, out);
        }
        if self.held.is_empty() {
            self.held = Vec::new();
        }
    }

    /// Adds a segment that starts at or before `next`, less what we have.
    fn append(&mut self, seq: u32, data: &[u8], missing: usize, skip: bool, out: &mut Found) {
        let next = self.next.unwrap_or(seq);
        let old = next.wrapping_sub(seq) as usize;
        if old > 0 && out.conflict.is_none() {
            out.conflict = self.compare(old, data);
        }
        if old >= data.len() + missing {
            return; // a retransmission
        }
        let new = data.get(old..).unwrap_or_default();
        self.next = Some(seq.wrapping_add((data.len() + missing) as u32));
        if !new.is_empty() {
            if self.total == 0 && self.tls.is_none() && could_start(new) {
                self.tls = Some(Records::default());
            }
            out.hello = self.hello.segment(new, old == 0).or(out.hello.take());
            if self.tls.as_mut().is_some_and(|t| !t.advance(new)) {
                self.tls = None;
            }
            if skip && self.tls.is_some() {
                self.tail = Vec::new();
                self.total = 0;
            } else {
                self.join(new, &mut out.joins);
                self.http.segment(new, old == 0, &mut out.requests);
            }
        }
        if missing > 0 {
            // Cut short by the capture: what follows does not join on.
            let next = seq.wrapping_add((data.len() + missing) as u32);
            self.lose_place(next, out);
        }
    }

    /// Compares a segment that starts `old` bytes back with what was sent
    /// before, as far as the tail still has it.
    fn compare(&self, old: usize, data: &[u8]) -> Option<Conflict> {
        if old == 1 && *data == [0] {
            return None; // a keep-alive probe repeats the last byte as junk
        }
        let again = &data[..old.min(data.len())];
        // Both end this far from the end of the stream.
        let end = self.tail.len().checked_sub(old - again.len())?;
        let n = again.len().min(end);
        Conflict::between(&self.tail[end - n..end], &again[again.len() - n..])
    }

    fn join(&mut self, new: &[u8], out: &mut Vec<Join>) {
        const KEEP: usize = JOIN_BYTES + 1;
        if !self.tail.is_empty() {
            let head = &new[..new.len().min(JOIN_BYTES)];
            let mut data = Vec::with_capacity(self.tail.len() + head.len());
            data.extend_from_slice(&self.tail);
            data.extend_from_slice(head);
            let at = self.tail.len();
            out.push(Join { data, from: at / KEEP, at, before: self.total, added: new.len() });
        }
        self.total = self.total.saturating_add(new.len());
        let new = &new[new.len().saturating_sub(KEEP)..];
        let excess = (self.tail.len() + new.len()).saturating_sub(KEEP);
        self.tail.drain(..excess);
        self.tail.extend_from_slice(new);
    }

    /// Continues at `seq`, past bytes we will never see.
    fn lose_place(&mut self, seq: u32, out: &mut Found) {
        self.http.lose_place(&mut out.requests);
        self.hello.reset();
        self.next = Some(seq);
        self.tail.clear();
        self.total = 0;
        self.tls = None;
    }

    fn restart(&mut self, seq: u32, out: &mut Found) {
        self.lose_place(seq, out);
        self.held = Vec::new();
        self.held_cost = 0;
    }
}

/// How far `seq` is ahead of `next`, across the wrap-around.
fn ahead(seq: u32, next: u32) -> i32 {
    seq.wrapping_sub(next) as i32
}

#[derive(Debug, Default)]
struct Stream {
    /// From the lower endpoint of the [`FlowKey`], and from the higher.
    dirs: [Direction; 2],
    last: f64,
}

impl Stream {
    fn cost(&self) -> usize {
        STREAM_COST + self.dirs[0].cost() + self.dirs[1].cost()
    }
}

/// Every TCP connection that has carried data.
#[derive(Debug)]
pub struct StreamTable {
    streams: HashMap<FlowKey, Stream>,
    bytes: usize,
    max_bytes: usize,
    found: Found,
}

impl Default for StreamTable {
    fn default() -> Self {
        Self::with_limit(MAX_BYTES)
    }
}

impl StreamTable {
    pub fn new() -> Self {
        Self::default()
    }

    fn with_limit(max_bytes: usize) -> Self {
        StreamTable { streams: HashMap::new(), bytes: 0, max_bytes, found: Found::default() }
    }

    pub fn len(&self) -> usize {
        self.streams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    /// Approximate memory in use.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Forgets a connection.
    pub fn remove(&mut self, key: &FlowKey) {
        if let Some(s) = self.streams.remove(key) {
            self.bytes -= s.cost();
        }
    }

    /// Adds a packet to its stream and returns what it completes. `start` is the sequence number of the sender's first byte, if
    /// its SYN was seen.
    pub fn on_packet(&mut self, pkt: &Packet, start: Option<u32>) -> &Found {
        self.found.joins.clear();
        self.found.requests.clear();
        self.found.hello = None;
        self.found.conflict = None;
        let done = pkt.tcp_flags.0 & (TcpFlags::FIN | TcpFlags::RST) != 0;
        if !pkt.is_tcp() || (pkt.payload.is_empty() && !done) {
            return &self.found;
        }
        let key = FlowKey::of(pkt);
        if pkt.payload.is_empty() && !self.streams.contains_key(&key) {
            return &self.found;
        }
        let mut added = 0;
        let s = self.streams.entry(key).or_insert_with(|| {
            added = STREAM_COST;
            Stream::default()
        });
        self.bytes += added;
        s.last = s.last.max(pkt.ts_secs());
        let i = usize::from(key.a != (pkt.src_ip, pkt.src_port));
        // A SYN uses up a sequence number before any data it carries.
        let seq = pkt.tcp_seq.wrapping_add(u32::from(pkt.tcp_flags.has(TcpFlags::SYN)));
        // One side alone could fake TLS to avoid inspection.
        let both_tls = s.dirs[1 - i].tls.is_some();
        let dir = &mut s.dirs[i];
        let before = dir.cost();
        if !pkt.payload.is_empty() {
            dir.segment(seq, start, &pkt.payload, pkt.payload_missing, both_tls, &mut self.found);
        }
        if done {
            dir.http.finish(&mut self.found.requests);
        }
        self.bytes = self.bytes + dir.cost() - before;
        if self.bytes > self.max_bytes {
            self.evict();
        }
        &self.found
    }

    /// Drops the least recently active streams until an eighth is free.
    fn evict(&mut self) {
        let mut by_age: Vec<(f64, FlowKey)> = self.streams.iter().map(|(k, s)| (s.last, *k)).collect();
        by_age.sort_unstable_by(|x, y| x.0.total_cmp(&y.0));
        for (_, key) in by_age {
            if self.bytes <= self.max_bytes / 8 * 7 {
                break;
            }
            self.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{AppLayer, Transport};

    fn seg(conn: u16, seq: u32, data: &[u8]) -> Packet {
        Packet {
            ts: jiff::Timestamp::from_second(1_700_000_000 + i64::from(conn)).unwrap(),
            src_ip: [10, 0, 0, 1].into(),
            dst_ip: [203, 0, 113, 5].into(),
            transport: Transport::Tcp,
            src_port: conn,
            dst_port: 8080,
            tcp_flags: TcpFlags(TcpFlags::ACK),
            tcp_seq: seq,
            ttl: 64,
            wire_len: 54 + data.len(),
            payload: data.to_vec(),
            payload_missing: 0,
            app: AppLayer::None,
        }
    }

    fn reply(p: Packet) -> Packet {
        Packet { src_ip: p.dst_ip, dst_ip: p.src_ip, src_port: p.dst_port, dst_port: p.src_port, ..p }
    }

    /// `cost` must be what the table thinks it holds.
    fn check(t: &StreamTable) {
        assert_eq!(t.bytes, t.streams.values().map(Stream::cost).sum::<usize>());
        for d in t.streams.values().flat_map(|s| &s.dirs) {
            assert_eq!(d.held_cost, d.held.iter().map(Held::cost).sum::<usize>());
            assert!(d.held_cost <= MAX_HELD && d.tail.len() <= JOIN_BYTES + 1);
        }
    }

    #[test]
    fn joins_segments_in_any_order_across_the_wrap() {
        let text: Vec<u8> = (0..200u8).collect();
        let start = u32::MAX - 90;
        let mut x = 7u64;
        for _ in 0..500 {
            // Cut at random, shuffle, and send some segments twice.
            let mut segs = Vec::new();
            let mut pos = 0;
            while pos < text.len() {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                let n = (1 + (x >> 33) as usize % 40).min(text.len() - pos);
                segs.push(seg(1, start.wrapping_add(pos as u32), &text[pos..pos + n]));
                if x >> 62 == 0 {
                    segs.push(segs[segs.len() / 2].clone());
                }
                pos += n;
            }
            for i in (1..segs.len()).rev() {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                segs.swap(i, (x >> 33) as usize % (i + 1));
            }
            let mut t = StreamTable::new();
            let mut got = Vec::new();
            for s in &segs {
                for j in &t.on_packet(s, Some(start)).joins {
                    if got.is_empty() {
                        got.extend_from_slice(&j.data[..j.at]);
                    }
                    assert_eq!(j.data[..j.at], got[..], "the tail is the stream so far");
                    got.extend_from_slice(&j.data[j.at..]);
                }
                check(&t);
            }
            assert_eq!(got, text);
        }
    }

    #[test]
    fn keeps_a_short_tail_and_marks_mid_stream() {
        let mut t = StreamTable::new();
        assert!(t.on_packet(&seg(1, 0, &[1; 512]), None).joins.is_empty());
        let j = t.on_packet(&seg(1, 512, &[2; 1400]), None).joins[0].clone();
        assert_eq!((j.from, j.at, j.data.len()), (0, 512, 1024), "all of the stream so far");
        let j = t.on_packet(&seg(1, 1912, b"x"), None).joins[0].clone();
        assert_eq!((j.from, j.at, j.data.len()), (1, 513, 514), "one byte of context");
        assert_eq!((j.before, j.added), (1912, 1));
    }

    #[test]
    fn a_lost_packet_is_skipped_once_enough_is_held() {
        let mut t = StreamTable::new();
        t.on_packet(&seg(1, 0, b"before"), None);
        let mut joins = Vec::new();
        for i in 0..40 {
            // 1000 bytes at offset 6 never arrive.
            joins.extend(t.on_packet(&seg(1, 1006 + i * 1000, &[i as u8; 1000]), None).joins.to_vec());
            check(&t);
        }
        assert_eq!(joins.len(), 39, "all but the first after the gap");
        assert!(joins.iter().all(|j| !j.data.starts_with(b"before")), "nothing joins over a gap");
    }

    #[test]
    fn finds_its_place_again_after_a_jump_back() {
        let mut t = StreamTable::new();
        t.on_packet(&seg(1, 3_000_000, b"old connection"), None);
        t.on_packet(&seg(1, 1000, b"new "), None);
        assert_eq!(t.on_packet(&seg(1, 1004, b"one"), None).joins[0].data, b"new one");
    }

    #[test]
    fn bytes_cut_by_the_capture_do_not_join() {
        let mut t = StreamTable::new();
        t.on_packet(&Packet { payload_missing: 100, ..seg(1, 0, b"abc") }, None);
        assert!(t.on_packet(&seg(1, 103, b"def"), None).joins.is_empty());
        assert_eq!(t.on_packet(&seg(1, 106, b"ghi"), None).joins[0].data, b"defghi");
    }

    #[test]
    fn data_in_a_syn_starts_after_it() {
        let mut t = StreamTable::new();
        t.on_packet(&Packet { tcp_flags: TcpFlags(TcpFlags::SYN), ..seg(1, 99, b"ab") }, Some(100));
        assert_eq!(t.on_packet(&seg(1, 102, b"cd"), Some(100)).joins[0].data, b"abcd");
    }

    #[test]
    fn tls_is_skipped_only_when_both_sides_speak_it() {
        let record = |kind: u8, n: usize| [vec![kind, 3, 3, (n >> 8) as u8, n as u8], vec![0xAA; n]].concat();
        let (hello, data) = (record(22, 600), record(23, 300));
        let n = hello.len() as u32;

        let mut t = StreamTable::new();
        t.on_packet(&seg(1, 0, &hello), None);
        assert_eq!(t.on_packet(&seg(1, n, &data), None).joins.len(), 1, "the server has not answered");
        t.on_packet(&reply(seg(1, 0, &hello)), None);
        let mut at = n + data.len() as u32;
        for part in data.chunks(7) {
            assert!(t.on_packet(&seg(1, at, part), None).joins.is_empty());
            at += part.len() as u32;
        }
        assert!(t.on_packet(&reply(seg(1, n, &data)), None).joins.is_empty());
        check(&t);

        // No longer TLS: inspected again.
        t.on_packet(&seg(1, at, b"plain "), None);
        assert_eq!(t.on_packet(&seg(1, at + 6, b"text"), None).joins[0].data, b"plain text");
    }

    #[test]
    fn conflicting_bytes_are_noticed() {
        let stream: Vec<u8> = (0..2000u32).map(|i| (i % 251) as u8).collect();
        let conflict = |sent: &[(usize, usize)], from: usize, again: &[u8]| {
            let mut t = StreamTable::new();
            for &(a, b) in sent {
                assert_eq!(t.on_packet(&seg(1, a as u32, &stream[a..b]), Some(0)).conflict, None);
            }
            t.on_packet(&seg(1, from as u32, again), Some(0)).conflict.clone()
        };
        let sent = [(0, 700), (700, 1400), (1500, 1600)];
        // The same bytes, cut anywhere: the last ones, old ones, or the gap.
        for (a, b) in [(700, 1400), (0, 700), (1000, 1200), (1300, 1500), (1500, 1600), (1500, 1550), (0, 2000)] {
            assert_eq!(conflict(&sent, a, &stream[a..b]), None, "{a}..{b}");
        }
        for (a, b) in [(1390, 1391), (888, 1400), (1300, 1500), (1500, 1600), (1500, 1550), (1200, 1650)] {
            for at in [a.max(888), (b - 1).min(1399).max(a)] {
                let mut other = stream[a..b].to_vec();
                other[at - a] ^= 0xFF;
                let c = conflict(&sent, a, &other).unwrap_or_else(|| panic!("{a}..{b} differs at {at}"));
                assert_ne!(c.first, c.again);
            }
        }
        assert_eq!(conflict(&sent, 1399, &[0]), None, "a keep-alive probe");
        assert!(conflict(&sent, 1398, &[0]).is_some());
        let c = conflict(&[(0, 40)], 0, &[&stream[..30], b"other text"].concat()).unwrap();
        assert_eq!((&c.first[..], &c.again[..]), (&stream[14..40], &[&stream[14..30], b"other text"].concat()[..]));
    }

    #[test]
    fn hellos_are_collected_in_any_order() {
        let hello = crate::tls::build_client_hello(Some("a.example"), &[b"h2"], 1500);
        let (a, b) = hello.split_at(1000);
        for order in [[(0, a), (1000, b)], [(1000, b), (0, a)]] {
            let mut t = StreamTable::new();
            assert_eq!(t.on_packet(&seg(1, order[0].0, order[0].1), Some(0)).hello, None);
            let h = t.on_packet(&seg(1, order[1].0, order[1].1), Some(0)).hello.clone();
            assert_eq!(h.expect("complete").sni.as_deref(), Some("a.example"));
            check(&t);
        }
    }

    #[test]
    fn a_hello_is_not_collected_across_a_gap() {
        let hello = crate::tls::build_client_hello(Some("a.example"), &[b"h2"], 5000);
        let mut t = StreamTable::new();
        t.on_packet(&seg(1, 0, &hello[..4000]), None);
        assert!(t.bytes() > STREAM_COST + 4000, "{} bytes", t.bytes());
        // The capture lost 100 bytes; what follows would complete the length.
        t.on_packet(&Packet { payload_missing: 100, ..seg(1, 4000, &hello[4000..4500]) }, None);
        assert!(t.bytes() < STREAM_COST + 2000, "forgotten");
        assert_eq!(t.on_packet(&seg(1, 4600, &hello[4500..]), None).hello, None);
    }

    #[test]
    fn collected_requests_count_as_memory() {
        let mut t = StreamTable::new();
        for i in 0..100 {
            t.on_packet(
                &seg(1, i * 200, &[if i == 0 { &b"GET /"[..] } else { b"aaaaa" }, &[b'a'; 195]].concat()),
                None,
            );
            check(&t);
        }
        t.on_packet(&seg(2, 0, &[b"GET /".to_vec(), vec![b'a'; 10_000]].concat()), None);
        assert!(t.bytes() > 10_000, "{} bytes", t.bytes());
        check(&t);
    }

    #[test]
    fn memory_is_limited_and_the_newest_streams_stay() {
        let mut t = StreamTable::with_limit(100_000);
        for conn in 1..2_000 {
            t.on_packet(&seg(conn, 0, &[0; 600]), None);
            t.on_packet(&seg(conn, 5_000, &[0; 600]), None); // held
            assert!(t.bytes() <= 100_000);
        }
        check(&t);
        assert!(t.len() > 30, "{} streams left", t.len());
        assert_eq!(t.on_packet(&seg(1_999, 600, b"x"), None).joins.len(), 1);
        for key in t.streams.keys().copied().collect::<Vec<_>>() {
            t.remove(&key);
        }
        assert_eq!(t.bytes(), 0);
    }
}

//! A sequence of TCP segments on a few connections, fed to the stream
//! table, which collects ClientHellos. Each segment is: connection (1 byte), sequence-number
//! offset (2), seconds since the last segment (1), length (1), payload.
#![no_main]
use ids_net::stream::{StreamTable, MAX_BYTES};
use ids_net::{AppLayer, Packet, TcpFlags, Transport};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut asm = StreamTable::new();
    let mut rest = data;
    let mut t = 0i64;
    while let [conn, s1, s2, dt, len, tail @ ..] = rest {
        let n = usize::from(*len).min(tail.len());
        let (payload, next) = tail.split_at(n);
        rest = next;
        t += i64::from(*dt);
        let pkt = Packet {
            ts: jiff::Timestamp::from_second(1_700_000_000 + t).unwrap(),
            src_ip: [10, 0, 0, conn % 4].into(),
            dst_ip: [203, 0, 113, 5].into(),
            transport: Transport::Tcp,
            src_port: 40_000 + u16::from(conn % 4),
            dst_port: 443,
            tcp_flags: TcpFlags(TcpFlags::ACK),
            // Near the wrap-around point, so offsets exercise it.
            tcp_seq: (u32::MAX - 1_000).wrapping_add(u32::from(u16::from_be_bytes([*s1, *s2]))),
            ttl: 64,
            wire_len: 54 + payload.len() + usize::from(conn >> 7) * 100,
            payload: payload.to_vec(),
            payload_missing: usize::from(conn >> 7) * 100,
            app: AppLayer::None,
        };
        let _ = asm.on_packet(&pkt, None);
        assert!(asm.len() <= 4 && asm.bytes() <= MAX_BYTES);
    }
});

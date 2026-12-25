//! Segments of a few connections, in both directions, fed to the stream
//! table. Each is: connection and direction (1 byte), sequence-number offset
//! (2), length (2), then a fill byte; the capture cuts some of them short.
#![no_main]
use ids_net::stream::{StreamTable, JOIN_BYTES, MAX_BYTES};
use ids_net::{AppLayer, FlowKey, Packet, TcpFlags, Transport};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut streams = StreamTable::new();
    for (n, seg) in data.chunks_exact(6).enumerate() {
        let [conn, s1, s2, l1, l2, fill] = *seg else { return };
        let (a, b) = (([10, 0, 0, 1].into(), 40_000 + u16::from(conn % 3)), ([203, 0, 113, 5].into(), 443));
        let (src, dst) = if conn & 4 == 0 { (a, b) } else { (b, a) };
        let len = usize::from(u16::from_be_bytes([l1, l2])) % 3_000;
        let mut payload = vec![fill; len];
        if fill & 1 == 0 {
            // A TLS record header, right or wrong about its length.
            payload.splice(..len.min(5), [22, 3, 3, l1 & 7, l2].into_iter().take(len));
        }
        let pkt = Packet {
            ts: jiff::Timestamp::from_second(1_700_000_000 + n as i64).unwrap(),
            src_ip: src.0,
            dst_ip: dst.0,
            transport: Transport::Tcp,
            src_port: src.1,
            dst_port: dst.1,
            tcp_flags: TcpFlags(if conn & 8 == 0 { TcpFlags::ACK } else { TcpFlags::SYN }),
            // Near the wrap-around point, so offsets exercise it.
            tcp_seq: (u32::MAX - 20_000).wrapping_add(u32::from(u16::from_be_bytes([s1, s2]))),
            ttl: 64,
            wire_len: 54 + len,
            payload,
            payload_missing: usize::from(conn >> 7) * 100,
            app: AppLayer::None,
        };
        let start = (conn & 16 == 0).then_some(u32::MAX - 20_000);
        for j in &streams.on_packet(&pkt, start).joins {
            assert!(j.from < j.at && j.at < j.data.len(), "both sides have data");
            assert!(j.at - j.from <= JOIN_BYTES && j.data.len() - j.at <= JOIN_BYTES);
            assert!(j.before >= j.at - j.from && j.added >= j.data.len() - j.at);
        }
        assert!(streams.len() <= 3 && streams.bytes() <= MAX_BYTES);
        if conn & 96 == 96 {
            streams.remove(&FlowKey::of(&pkt));
        }
    }
    for port in 40_000..40_003 {
        let (a, b) = (([10, 0, 0, 1].into(), port), ([203, 0, 113, 5].into(), 443));
        streams.remove(&FlowKey { a, b, transport: Transport::Tcp });
    }
    assert_eq!(streams.bytes(), 0, "memory is accounted for");
});

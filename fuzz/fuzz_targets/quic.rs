//! QUIC client Initial packets. Random bytes rarely pass AES-GCM, so half
//! the inputs are wrapped in properly encrypted Initials first: mode byte,
//! then records of version (1 byte), seconds since the last record (1),
//! length (2) and plaintext frames. The other half are raw datagrams.
#![no_main]
use ids_net::quic::{self, InitialAssembler};
use ids_net::{AppLayer, Packet, TcpFlags, Transport};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else { return };
    if mode % 2 == 0 {
        let _ = quic::looks_like_initial(rest);
        let _ = quic::open_client_initials(rest, None);
        let _ = quic::open_client_initials(rest, Some(&[1, 2, 3, 4, 5, 6, 7, 8]));
        return;
    }
    let mut asm = InitialAssembler::new();
    let mut rest = rest;
    let mut t = 0i64;
    while let [v, dt, l1, l2, tail @ ..] = rest {
        let n = usize::from(u16::from_be_bytes([*l1, *l2])).min(tail.len());
        let (frames, next) = tail.split_at(n);
        rest = next;
        t += i64::from(*dt);
        let version = if v % 2 == 0 { quic::VERSION_1 } else { quic::VERSION_2 };
        // A few connections, by the version byte's high bits.
        let conn = v >> 6;
        let dcid = [conn; 8];
        let datagram = quic::build_client_initial(version, &dcid, &[conn], u32::from(*dt), frames);
        let init = quic::open_client_initials(&datagram, None).expect("our own packet decrypts");
        assert_eq!(init.version, version);
        let pkt = Packet {
            ts: chrono::DateTime::from_timestamp(1_700_000_000 + t, 0).unwrap(),
            src_ip: [10, 0, 0, conn].into(),
            dst_ip: [203, 0, 113, 5].into(),
            transport: Transport::Udp,
            src_port: 40_000,
            dst_port: 443,
            tcp_flags: TcpFlags::default(),
            tcp_seq: 0,
            ttl: 64,
            wire_len: 42 + datagram.len(),
            payload: datagram,
            payload_missing: 0,
            app: AppLayer::None,
        };
        if let Some(h) = asm.on_packet(&pkt) {
            assert!(h.ja4.starts_with('q'), "{}", h.ja4);
        }
        assert!(asm.tracked() <= 4);
    }
});

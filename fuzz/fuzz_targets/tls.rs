//! The start of a client's TCP stream, possibly a TLS ClientHello.
#![no_main]
use ids_net::tls::{parse_client_hello, parse_handshake, Parsed};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The same message without TLS records, as QUIC carries it.
    if let Parsed::Hello(h) = parse_handshake(data, 'q') {
        assert!(h.ja4.starts_with('q'));
    }
    if let Parsed::Hello(h) = parse_client_hello(data) {
        // a_b_c with fixed-width parts
        let parts: Vec<&str> = h.ja4.split('_').collect();
        assert_eq!(parts.len(), 3, "{}", h.ja4);
        assert_eq!((parts[0].len(), parts[1].len(), parts[2].len()), (10, 12, 12), "{}", h.ja4);
        let _ = h.version_name();
    }
});

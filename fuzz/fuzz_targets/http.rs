//! The start of an HTTP request in a TCP segment.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if ids_net::http::looks_like_request(data) {
        let _ = ids_net::http::parse(data);
    }
});

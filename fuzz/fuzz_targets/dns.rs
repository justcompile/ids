//! A DNS message, as carried over UDP.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = ids_net::dns::parse(data);
});

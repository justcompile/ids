//! A whole pcap or pcapng file: the file reader, then every frame through the decoder.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::BufReader;

fuzz_target!(|data: &[u8]| {
    let _ = ids_net::capture::read_capture(BufReader::new(data), |_| true);
});

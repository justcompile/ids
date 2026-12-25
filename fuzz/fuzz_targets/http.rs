//! HTTP requests: the parser, and the reader that collects them from the
//! segments of a stream. The first byte sets how the stream is cut.
#![no_main]
use ids_net::http::{looks_like_request, parse, RequestReader};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if looks_like_request(data) {
        let _ = parse(data);
    }
    let Some((&cut, stream)) = data.split_first() else { return };
    let mut reader = RequestReader::default();
    let mut out = Vec::new();
    for (n, segment) in stream.chunks(1 + usize::from(cut)).enumerate() {
        reader.segment(segment, n % 7 != 6, &mut out);
        if n % 11 == 10 {
            reader.finish(&mut out);
        }
        assert!(reader.cost() <= 128 * 1024);
    }
    reader.lose_place(&mut out);
    for r in &out {
        assert!(looks_like_request(&r.data) && r.data.len() <= 24 * 1024);
        assert!(r.seen.iter().all(|&n| n < r.data.len()), "something new to see");
    }
});

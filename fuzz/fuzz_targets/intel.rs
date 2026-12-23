//! A threat-intel list, as downloaded from a feed, and lookups of each of
//! its lines.
#![no_main]
use ids_detect::intel::{IntelSet, ListInfo};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut set = IntelSet::default();
    set.add_list(ListInfo::default(), &text);
    for line in text.lines().take(64) {
        let _ = set.lookup(line);
        let _ = set.domain(line);
    }
});

//! One captured frame. The first byte picks the link type and the second how
//! many bytes the frame had on the wire beyond those captured (snaplen cuts).
#![no_main]
use ids_net::LinkType;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [link, cut, frame @ ..] = data else { return };
    let link = match link % 5 {
        0 => LinkType::Ethernet,
        1 => LinkType::RawIp,
        2 => LinkType::Null,
        3 => LinkType::LinuxSll,
        _ => LinkType::LinuxSll2,
    };
    let wire_len = frame.len() + usize::from(*cut) * 16;
    if let Some(p) = ids_net::decode(link, chrono::DateTime::UNIX_EPOCH, frame, wire_len) {
        assert!(p.payload.len() <= frame.len());
        let _ = (p.payload_len(), p.ports(), format!("{p:?}"));
    }
});

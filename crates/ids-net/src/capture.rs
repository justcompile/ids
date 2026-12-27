//! Packet sources: pcap / pcapng files, and live interfaces (feature `live`).

use crate::decode::{decode, LinkType};
use crate::packet::Packet;
use anyhow::{bail, Context};
use jiff::Timestamp;
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::{Block, PcapNgReader};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Default, Clone, Copy, serde::Serialize)]
pub struct CaptureStats {
    /// Frames read from the source.
    pub frames: u64,
    /// Frames decoded into IP packets.
    pub decoded: u64,
    /// Frames that were not IP or could not be parsed.
    pub skipped: u64,
    /// Frames dropped by the kernel / interface (live capture only).
    pub dropped: u64,
}

fn dur_to_ts(d: Duration) -> Timestamp {
    Timestamp::new(d.as_secs() as i64, d.subsec_nanos() as i32).unwrap_or_else(|_| Timestamp::now())
}

/// Reads every packet of a pcap or pcapng file, calling `f` for each decoded
/// IP packet. Returning `false` from `f` stops reading early.
pub fn read_file(path: &Path, f: impl FnMut(Packet) -> bool) -> anyhow::Result<CaptureStats> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    read_capture(BufReader::with_capacity(1 << 20, file), f)
}

/// Like [`read_file`], from any reader holding a pcap or pcapng capture.
pub fn read_capture<R: Read>(
    mut reader: BufReader<R>,
    mut f: impl FnMut(Packet) -> bool,
) -> anyhow::Result<CaptureStats> {
    let buf = reader.fill_buf().context("reading capture file magic")?;
    if buf.len() < 4 {
        bail!("not a capture file: too short");
    }
    let pcapng = buf[..4] == [0x0A, 0x0D, 0x0D, 0x0A];
    let mut stats = CaptureStats::default();

    if pcapng {
        let mut ng = PcapNgReader::new(reader).context("reading pcapng header")?;
        while let Some(block) = ng.next_block() {
            // `state` holds the current section's interfaces, which is what
            // packet interface ids refer to; they restart in each section.
            let (block, state) = match block {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!("pcapng: stopping at damaged block: {e}");
                    break;
                }
            };
            let (iface, ts, orig_len, data) = match block {
                Block::InterfaceDescription(idb) => {
                    if LinkType::from_pcap(u32::from(idb.linktype)).is_none() {
                        tracing::warn!("pcapng: unsupported link type {:?}", idb.linktype);
                    }
                    continue;
                }
                Block::EnhancedPacket(epb) => (epb.interface_id as usize, epb.timestamp, epb.original_len, epb.data),
                Block::SimplePacket(spb) => (0, Duration::ZERO, spb.original_len, spb.data),
                _ => continue,
            };
            stats.frames += 1;
            let link = state.interfaces().get(iface).and_then(|i| LinkType::from_pcap(u32::from(i.linktype)));
            let Some(link) = link else {
                stats.skipped += 1;
                continue;
            };
            match decode(link, dur_to_ts(ts), &data, orig_len as usize) {
                Some(p) => {
                    stats.decoded += 1;
                    if !f(p) {
                        break;
                    }
                }
                None => stats.skipped += 1,
            }
        }
    } else {
        let mut rd = PcapReader::new(reader).context("reading pcap header (is this a capture file?)")?;
        let dl = u32::from(rd.header().datalink);
        let Some(link) = LinkType::from_pcap(dl) else {
            bail!("unsupported pcap link type {dl}");
        };
        while let Some(pkt) = rd.next_packet() {
            let pkt = match pkt {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!("pcap: stopping at damaged record: {e}");
                    break;
                }
            };
            stats.frames += 1;
            match decode(link, dur_to_ts(pkt.timestamp()), pkt.data(), pkt.orig_len() as usize) {
                Some(p) => {
                    stats.decoded += 1;
                    if !f(p) {
                        break;
                    }
                }
                None => stats.skipped += 1,
            }
        }
    }
    Ok(stats)
}

#[cfg(feature = "live")]
pub mod live {
    //! Live capture through libpcap. Needs root (or BPF device access on macOS).

    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Debug, Clone, serde::Serialize)]
    pub struct InterfaceInfo {
        pub name: String,
        pub description: Option<String>,
        pub addresses: Vec<String>,
        pub up: bool,
        pub loopback: bool,
    }

    pub fn list_interfaces() -> anyhow::Result<Vec<InterfaceInfo>> {
        let devs = pcap::Device::list().context("listing interfaces")?;
        Ok(devs
            .into_iter()
            .map(|d| InterfaceInfo {
                up: d.flags.is_up(),
                loopback: d.flags.is_loopback(),
                addresses: d.addresses.iter().map(|a| a.addr.to_string()).collect(),
                description: d.desc,
                name: d.name,
            })
            .collect())
    }

    pub fn default_interface() -> anyhow::Result<String> {
        match pcap::Device::lookup().context("looking up default interface")? {
            Some(d) => Ok(d.name),
            None => bail!("no capture interface found; pass --interface"),
        }
    }

    /// How long to wait for packets before checking whether to stop.
    const TIMEOUT_MS: i32 = 250;

    pub struct LiveCapture {
        cap: pcap::Capture<pcap::Active>,
        link: LinkType,
        pub interface: String,
    }

    impl LiveCapture {
        pub fn open(interface: &str, bpf: Option<&str>, promisc: bool, snaplen: i32) -> anyhow::Result<Self> {
            #[cfg_attr(target_os = "linux", allow(unused_mut))]
            let mut cap = pcap::Capture::from_device(interface)
                .with_context(|| format!("interface {interface}"))?
                .promisc(promisc)
                .snaplen(snaplen)
                .timeout(TIMEOUT_MS)
                .immediate_mode(true)
                .open()
                .with_context(|| format!("opening {interface} for capture (live capture needs root: try sudo)"))?;
            // Linux ignores the timeout while no packets arrive, so there
            // `wait` limits how long a quiet interface can block.
            #[cfg(target_os = "linux")]
            let mut cap = cap.setnonblock().context("making the capture non-blocking")?;
            if let Some(filter) = bpf.filter(|f| !f.trim().is_empty()) {
                cap.filter(filter, true).with_context(|| format!("invalid BPF filter '{filter}'"))?;
            }
            let dl = cap.get_datalink().0;
            let Some(link) = LinkType::from_pcap(dl as u32) else {
                bail!("unsupported link type {dl} on {interface}");
            };
            Ok(LiveCapture { cap, link, interface: interface.to_string() })
        }

        /// Waits a moment for more packets, after none were ready.
        #[cfg(target_os = "linux")]
        fn wait(&self) {
            use std::os::fd::AsRawFd;
            let mut fd = libc::pollfd { fd: self.cap.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: `fd` is one valid pollfd, and the capture keeps its descriptor open.
            unsafe { libc::poll(&mut fd, 1, TIMEOUT_MS) };
        }

        /// The read itself waited for packets.
        #[cfg(not(target_os = "linux"))]
        fn wait(&self) {}

        /// Captures until `stop` is set, calling `f` for each decoded packet.
        pub fn run(&mut self, stop: &AtomicBool, mut f: impl FnMut(Packet)) -> anyhow::Result<CaptureStats> {
            let mut stats = CaptureStats::default();
            while !stop.load(Ordering::Relaxed) {
                match self.cap.next_packet() {
                    Ok(p) => {
                        stats.frames += 1;
                        let tv = p.header.ts;
                        #[allow(clippy::unnecessary_cast)] // time_t is i32 on some targets
                        let ts = Timestamp::new(tv.tv_sec as i64, (tv.tv_usec as i32).clamp(0, 999_999) * 1000)
                            .unwrap_or_else(|_| Timestamp::now());
                        match decode(self.link, ts, p.data, p.header.len as usize) {
                            Some(pkt) => {
                                stats.decoded += 1;
                                f(pkt);
                            }
                            None => stats.skipped += 1,
                        }
                    }
                    Err(pcap::Error::TimeoutExpired) => self.wait(),
                    Err(e) => return Err(e).context("capture failed"),
                }
            }
            if let Ok(s) = self.cap.stats() {
                stats.dropped = u64::from(s.dropped) + u64::from(s.if_dropped);
            }
            Ok(stats)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_synthesised_pcap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.pcap");
        let summary = crate::synth::write_pcap(&path, &crate::synth::SynthOptions::small()).unwrap();
        let mut n = 0u64;
        let mut last = 0.0;
        let stats = read_file(&path, |p| {
            assert!(p.ts_secs() >= last, "packets must be time ordered");
            last = p.ts_secs();
            n += 1;
            true
        })
        .unwrap();
        assert_eq!(stats.frames, summary.packets as u64);
        assert_eq!(stats.decoded, n);
        assert_eq!(stats.skipped, 0);
    }

    #[test]
    fn early_stop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.pcap");
        crate::synth::write_pcap(&path, &crate::synth::SynthOptions::small()).unwrap();
        let mut n = 0;
        read_file(&path, |_| {
            n += 1;
            n < 5
        })
        .unwrap();
        assert_eq!(n, 5);
    }

    /// A few synthetic Ethernet frames with their timestamps in microseconds.
    fn sample_frames() -> Vec<(u64, Vec<u8>)> {
        let (frames, _) = crate::synth::generate(&crate::synth::SynthOptions::small());
        frames.into_iter().take(20).map(|(t, data)| ((t * 1e6) as u64, data)).collect()
    }

    /// Encodes a pcapng block by hand, so the tests do not depend on the
    /// library's writer and reader agreeing with each other.
    fn ng_block(kind: u32, mut body: Vec<u8>) -> Vec<u8> {
        body.resize(body.len().next_multiple_of(4), 0);
        let len = (body.len() as u32 + 12).to_le_bytes();
        [&kind.to_le_bytes()[..], &len, &body, &len].concat()
    }

    fn ng_section() -> Vec<u8> {
        let body = [&0x1A2B_3C4Du32.to_le_bytes()[..], &1u16.to_le_bytes(), &0u16.to_le_bytes(), &[0xFF; 8]].concat();
        ng_block(0x0A0D_0D0A, body)
    }

    /// Interface description; `tsresol` is the if_tsresol option (power of ten).
    fn ng_interface(linktype: u16, tsresol: Option<u8>) -> Vec<u8> {
        let mut body = [&linktype.to_le_bytes()[..], &[0; 2], &0u32.to_le_bytes()].concat();
        if let Some(r) = tsresol {
            body.extend([9, 0, 1, 0, r, 0, 0, 0, 0, 0, 0, 0]);
        }
        ng_block(1, body)
    }

    fn ng_packet(ts: u64, data: &[u8]) -> Vec<u8> {
        let len = data.len() as u32;
        let head = [0, (ts >> 32) as u32, ts as u32, len, len];
        ng_block(6, [&head.map(u32::to_le_bytes).concat()[..], data].concat())
    }

    fn read_bytes(bytes: &[u8]) -> (CaptureStats, Vec<i64>) {
        let mut ts = Vec::new();
        let stats = read_capture(BufReader::new(bytes), |p| {
            ts.push(p.ts.as_microsecond());
            true
        })
        .unwrap();
        (stats, ts)
    }

    #[test]
    fn short_or_foreign_input_is_an_error() {
        for bytes in [&b""[..], b"\x0a\x0d", b"GET / HTTP/1.1\r\n\r\n........................"] {
            assert!(read_capture(BufReader::new(bytes), |_| true).is_err(), "{bytes:?}");
        }
    }

    #[test]
    fn reads_files_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.pcap");
        let frames = sample_frames();
        let mut w = pcap_file::pcap::PcapWriter::new(std::fs::File::create(&path).unwrap()).unwrap();
        for (_, f) in &frames {
            w.write_packet(&pcap_file::pcap::PcapPacket::new(Duration::from_secs(1), f.len() as u32, f).unwrap())
                .unwrap();
        }
        drop(w);
        assert_eq!(read_file(&path, |_| true).unwrap().decoded, frames.len() as u64);
        assert!(read_file(&dir.path().join("missing.pcap"), |_| true).is_err());
    }

    #[test]
    fn pcapng_timestamps_honour_interface_resolution() {
        let frames = sample_frames();
        let want: Vec<i64> = frames.iter().map(|(t, _)| *t as i64).collect();
        // No if_tsresol option means microseconds; 9 means nanoseconds.
        for (tsresol, scale) in [(None, 1), (Some(6), 1), (Some(9), 1000)] {
            let mut file = [ng_section(), ng_interface(1, tsresol)].concat();
            for (t, data) in &frames {
                file.extend(ng_packet(t * scale, data));
            }
            let (stats, got) = read_bytes(&file);
            assert_eq!(stats.decoded, frames.len() as u64, "tsresol {tsresol:?}");
            assert_eq!(got, want, "tsresol {tsresol:?}");
        }
    }

    #[test]
    fn pcapng_interfaces_restart_in_each_section() {
        let (t, eth) = sample_frames().remove(0);
        // First section: raw IP (101). Second: Ethernet. Both use interface 0.
        let file = [
            ng_section(),
            ng_interface(101, None),
            ng_packet(t, &eth[14..]),
            ng_section(),
            ng_interface(1, None),
            ng_packet(t, &eth),
        ]
        .concat();
        let (stats, _) = read_bytes(&file);
        assert_eq!((stats.frames, stats.decoded, stats.skipped), (2, 2, 0));
    }

    #[test]
    fn reads_pcap_truncated_by_snaplen() {
        // As written by `tcpdump -s 60`: full length on the wire, 60 bytes kept.
        let frames = sample_frames();
        let mut file = [0xA1B2_C3D4u32, 0x0004_0002, 0, 0, 60, 1].map(u32::to_le_bytes).concat();
        for (t, data) in &frames {
            let kept = &data[..data.len().min(60)];
            let head = [(t / 1_000_000) as u32, (t % 1_000_000) as u32, kept.len() as u32, 1400];
            file.extend(head.map(u32::to_le_bytes).concat());
            file.extend(kept);
        }
        let (stats, _) = read_bytes(&file);
        assert_eq!((stats.frames, stats.decoded, stats.skipped), (frames.len() as u64, frames.len() as u64, 0));
    }

    #[test]
    fn rejects_non_capture() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.pcap");
        std::fs::write(&path, b"definitely not a pcap file").unwrap();
        assert!(read_file(&path, |_| true).is_err());
    }
}

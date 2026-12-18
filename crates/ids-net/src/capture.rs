//! Packet sources: pcap / pcapng files, and live interfaces (feature `live`).

use crate::decode::{decode, LinkType};
use crate::packet::Packet;
use anyhow::{bail, Context};
use chrono::{DateTime, TimeZone, Utc};
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::{Block, PcapNgReader};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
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

fn dur_to_ts(d: Duration) -> DateTime<Utc> {
    Utc.timestamp_opt(d.as_secs() as i64, d.subsec_nanos()).single().unwrap_or_else(Utc::now)
}

/// Reads every packet of a pcap or pcapng file, calling `f` for each decoded
/// IP packet. Returning `false` from `f` stops reading early.
pub fn read_file(path: &Path, mut f: impl FnMut(Packet) -> bool) -> anyhow::Result<CaptureStats> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).context("reading capture file magic")?;
    file.seek(SeekFrom::Start(0))?;
    let reader = BufReader::with_capacity(1 << 20, file);
    let mut stats = CaptureStats::default();

    if magic == [0x0A, 0x0D, 0x0D, 0x0A] {
        let mut ng = PcapNgReader::new(reader).context("reading pcapng header")?;
        let mut links: Vec<Option<LinkType>> = Vec::new();
        while let Some(block) = ng.next_block() {
            let block = match block {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!("pcapng: stopping at damaged block: {e}");
                    break;
                }
            };
            let (iface, ts, orig_len, data) = match block {
                Block::InterfaceDescription(idb) => {
                    let lt = LinkType::from_pcap(u32::from(idb.linktype));
                    if lt.is_none() {
                        tracing::warn!("pcapng: unsupported link type {:?}", idb.linktype);
                    }
                    links.push(lt);
                    continue;
                }
                Block::EnhancedPacket(epb) => (epb.interface_id as usize, epb.timestamp, epb.original_len, epb.data),
                Block::SimplePacket(spb) => (0, Duration::ZERO, spb.original_len, spb.data),
                _ => continue,
            };
            stats.frames += 1;
            let Some(Some(link)) = links.get(iface).copied() else {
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
            match decode(link, dur_to_ts(pkt.timestamp), &pkt.data, pkt.orig_len as usize) {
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

    pub struct LiveCapture {
        cap: pcap::Capture<pcap::Active>,
        link: LinkType,
        pub interface: String,
    }

    impl LiveCapture {
        pub fn open(interface: &str, bpf: Option<&str>, promisc: bool, snaplen: i32) -> anyhow::Result<Self> {
            let mut cap = pcap::Capture::from_device(interface)
                .with_context(|| format!("interface {interface}"))?
                .promisc(promisc)
                .snaplen(snaplen)
                .timeout(250)
                .immediate_mode(true)
                .open()
                .with_context(|| format!("opening {interface} for capture (live capture needs root: try sudo)"))?;
            if let Some(filter) = bpf.filter(|f| !f.trim().is_empty()) {
                cap.filter(filter, true).with_context(|| format!("invalid BPF filter '{filter}'"))?;
            }
            let dl = cap.get_datalink().0;
            let Some(link) = LinkType::from_pcap(dl as u32) else {
                bail!("unsupported link type {dl} on {interface}");
            };
            Ok(LiveCapture { cap, link, interface: interface.to_string() })
        }

        /// Captures until `stop` is set, calling `f` for each decoded packet.
        pub fn run(&mut self, stop: &AtomicBool, mut f: impl FnMut(Packet)) -> anyhow::Result<CaptureStats> {
            let mut stats = CaptureStats::default();
            while !stop.load(Ordering::Relaxed) {
                match self.cap.next_packet() {
                    Ok(p) => {
                        stats.frames += 1;
                        let tv = p.header.ts;
                        #[allow(clippy::unnecessary_cast)] // time_t is i32 on some targets
                        let ts = Utc
                            .timestamp_opt(tv.tv_sec as i64, (tv.tv_usec as u32).min(999_999) * 1000)
                            .single()
                            .unwrap_or_else(Utc::now);
                        match decode(self.link, ts, p.data, p.header.len as usize) {
                            Some(pkt) => {
                                stats.decoded += 1;
                                f(pkt);
                            }
                            None => stats.skipped += 1,
                        }
                    }
                    Err(pcap::Error::TimeoutExpired) => continue,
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

    #[test]
    fn rejects_non_capture() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.pcap");
        std::fs::write(&path, b"definitely not a pcap file").unwrap();
        assert!(read_file(&path, |_| true).is_err());
    }
}

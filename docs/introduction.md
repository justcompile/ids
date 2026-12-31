# ids: network and host intrusion detection

`ids` is an intrusion detection system written in Rust. A single binary can act as:

- a **network sensor** that captures live traffic (libpcap) or reads pcap/pcapng files
- a **host agent** that monitors file integrity, authentication logs and new processes
- a **collector with a web dashboard** that receives alerts from any number of sensors and agents

Four detection methods run over the same event stream:

| Method | What it catches |
|---|---|
| **Signatures** | YAML rules matching packet headers, TCP flags, payload content/regex, parsed HTTP, DNS and TLS fields (server name and JA4 fingerprint, from TLS over TCP and from QUIC/HTTP/3), or host event fields. 47 rules ship in `rules/`. |
| **Behaviour** | Port scans and host sweeps, SYN floods, brute force, DNS tunnelling, C2 beaconing, conflicting TCP retransmissions (IDS evasion), authentication failure bursts ("success after failures"), file integrity and persistence changes. |
| **Threat intel** | Lists of known-bad addresses, networks, domains and JA4 fingerprints, from files or HTTPS feeds, refreshed while running and matched against connections, DNS lookups, TLS server names and HTTP hosts. |
| **Anomaly** | Per-host EWMA baselines of outbound bytes, packets, connections and fan-out (per workload, for pods in Kubernetes); flags large z-score deviations and names the busiest peers and ports. The baseline can be learned from a capture and saved. |

Alerts are EVE-style JSON lines, so you can ship them to Loki, Elastic, Splunk or any SIEM, and they stream live to the dashboard. When the source looked the destination up in DNS, alerts carry the name as `dst_name`, so a beacon to a bare address still says which domain it belongs to.

![The dashboard](dashboard.png)

New to ids? Start with the [quick start](quick-start.md), which detects eight attacks in a synthetic capture in a minute, then pick a way to [run it](running/index.md).

The source is on [GitHub](https://github.com/justcompile/ids), where releases have binaries for Linux (x86_64 and arm64) and macOS (arm64).

# ids — network and host intrusion detection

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

![dashboard](docs/dashboard.png)

**Documentation: <https://justcompile.github.io/ids/>**

## Quick start

```sh
cargo build --release
alias ids=./target/release/ids

# 1. Generate a 40-minute synthetic capture containing eight labelled attacks
ids synth demo.pcap

# 2. Analyse it offline
ids pcap demo.pcap

# 3. Or replay it into the dashboard: http://127.0.0.1:8080
ids serve --replay demo.pcap
```

`ids pcap demo.pcap` detects every scenario in the synthetic capture:

```
alerts            26   critical 2 · high 11 · medium 12 · low 1
       1  BHV-BEACON             Periodic beaconing (possible C2)
       1  BHV-PORTSCAN           Port scan detected
       1  BHV-BRUTEFORCE         Possible SSH brute force
       1  BHV-DNS-TUNNEL         DNS tunnelling: many unique subdomains
       1  BHV-SYNFLOOD           SYN flood detected
       1  ANOM-BYTES-OUT         Anomalous outbound volume
       1  NET-1014               Log4Shell JNDI lookup (CVE-2021-44228)
       1  NET-1050               Reverse shell command in traffic
       1  NET-1070               TLS connection to a cryptocurrency mining pool
       1  NET-1071               TLS connection to a dynamic DNS or tunnelling service
       ...
```

Two hours of benign-only traffic (`ids synth benign.pcap --benign --minutes 120`) produces zero alerts.

## Documentation

The [documentation site](https://justcompile.github.io/ids/) is built from [`docs/`](docs/), so each page also reads on GitHub:

- **Running it:** [ways to run it](docs/running/index.md), [network sensor](docs/running/sensor.md), [host agent](docs/running/agent.md), [collector and dashboard](docs/running/collector.md), [systemd services](docs/running/systemd.md), [Kubernetes](docs/running/kubernetes.md)
- **Detection:** [rules](docs/detection/rules.md), [suppressions](docs/detection/suppressions.md), [anomaly baselines](docs/detection/anomaly.md), [threat intel](docs/detection/threat-intel.md)
- **Reference:** [configuration](docs/reference/configuration.md), [alert format](docs/reference/alerts.md), [HTTP API](docs/reference/api.md), [limitations](docs/limitations.md)
- **Internals:** [architecture](docs/architecture.md), [development](docs/development.md), and the design documents for [telemetry and retrohunting](docs/design/telemetry-and-retrohunting.md) and [Kubernetes](docs/design/kubernetes.md)

## Development

```sh
make help          # list targets
make check         # fmt check + clippy (with and without libpcap) + tests + rules check
make docs          # build the documentation site into target/book, and check its links
```

Requires Rust 1.95 or newer. More in [Development](docs/development.md); planned work is in [TODO.md](TODO.md).

## Acknowledgements

TLS client fingerprints use [JA4](https://github.com/FoxIO-LLC/ja4) by FoxIO, implemented from its specification (JA4 is BSD 3-Clause licensed). The implementation matches FoxIO's reference output for all 180 ClientHellos in their test captures (137 over TCP, 43 over QUIC). QUIC Initial decryption follows RFC 9001 and RFC 9369 and is tested against their example packets.

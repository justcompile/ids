# Next steps

Roughly in priority order within each section. The `[ ]` items are open; tick them as they land.
Effort: **S** = hours, **M** = a day or two, **L** = a week or more.

## 1. Linux first

`ids` is meant to run on Linux machines; macOS is for development. In this order:

- [x] **One build for every distribution** (S). `make linux` builds on AlmaLinux 8 with libpcap linked in; CI runs it on Rocky Linux 9 and 10, Amazon Linux 2023, and Debian 12 and 13.
- [ ] **Run the sensor and host agent as root on Linux** (S). Confirm live capture on a real interface, `/var/log/auth.log` / `/var/log/secure` parsing, and that FIM can read `/etc/sudoers`. Fix what turns up before building on it.
- [ ] **journald reader** (S). Read the systemd journal directly: Debian 12 and Amazon Linux 2023 write no `auth.log` or `secure` by default.
- [ ] **eBPF process and connection events** (L). With `aya`: every process start and outgoing connection as it happens, instead of a poll every 2 s, and the process (and container) named on network alerts. Falls back to polling where the kernel does not support it. Test on Rocky 9's kernel (5.14), the oldest supported.
- [ ] **Capture on several interfaces** (M). On a container host, traffic between containers never reaches `eth0`.
- [ ] **systemd unit and packages** (M). Units for the sensor, agent and server, a Dockerfile (sensor with `--net=host`), and distribution packages.
- [ ] **eBPF file events** (M). Immediate file integrity events that name the process, keeping the scan as a periodic reconciliation. Replaces inotify where available.

## 2. Verify and harden what exists

- [ ] **Run live capture as root and tune on real traffic** (S). Run `make sensor IFACE=en0` (not `sudo make`: it asks for sudo itself, and building as root leaves root-owned files in `target/`). Leave it running for a day and adjust thresholds (`portscan.distinct_ports`, `beacon.max_cv`, `anomaly.z_threshold`) against real false positives.
- [x] **Put the project under git and add CI** (S). GitHub Actions: lint, tests on Ubuntu + macOS, MSRV, no-libpcap build, `cargo audit`, tagged releases, Dependabot.
- [x] **Linux arm64 release builds** (S). `release.yml` builds `aarch64-unknown-linux-gnu` on the free `ubuntu-24.04-arm` runner now that the repository is public.
- [x] **Fuzz the parsers** (M). `cargo-fuzz` targets in `fuzz/` for the capture reader, decoder, DNS, HTTP, TLS, QUIC, the ClientHello buffer and the whole engine; `make fuzz`, and a CI job (seeds only on PRs, 10 minutes per target nightly).
- [x] **Benchmarks** (S). `make bench`: Criterion benches for decoding, rule matching and the engine. On an M4 Pro, 1.45 million packets/s with 40 rules and 242,000 with 400.
- [x] **Soak test memory** (S). `make soak`: a day of traffic does not accumulate state (27 MB), and floods of spoofed addresses hit a cap on every engine table (about 340 MB, was unbounded). Full tables drop the entries with the least evidence first.
- [x] **Replace `serde_yaml`** (S). Its `unsafe-libyaml` is unmaintained (RUSTSEC-2024-0449); rules now load with `yaml_serde`, the YAML organisation's maintained continuation.
- [x] **Replace `chrono`** (M). Unmaintained (RUSTSEC-2026-0543); timestamps now use `jiff`, in the same alert JSON format as before.

## 3. Detection coverage

- [x] **TCP stream reassembly** (L). Segments are put in order per flow (64 MB cap in total). `content`/`regex` rules match across them; `http` rules and threat intel see whole requests (pipelined, chunked, first 8 KB of a body); TLS ClientHellos are collected on the same layer. `BHV-TCP-OVERLAP` flags bytes resent with different content.
- [x] **TLS metadata** (M). ClientHello SNI, ALPN and JA4 (reassembled when split across segments), a `tls: { sni, ja4, alpn }` rule section and three TLS rules. QUIC v1/v2 Initial packets are decrypted for the same fields. Alerts are named from the source's DNS lookups (`dst_name`), ECH is flagged, and NET-1073/1074 flag DNS over HTTPS, TLS and QUIC.
- [x] **Threat-intel lists** (M). IP/CIDR, domain and JA4 lists from files or HTTPS feeds, refreshed while running, matched by a dedicated detector (`INTEL-*` alerts); `ids intel update|list|lookup`.
- [ ] **STIX/TAXII and CSV intel feeds** (M). Read TAXII 2.1 collections and abuse.ch's CSV/JSON exports directly, and URL indicators (match HTTP requests by host and path).
- [ ] **More protocol parsers** (M each). SSH banners (client versions/tools), SMB (lateral movement, PsExec), SMTP, ICMP payload heuristics.
- [ ] **Snort/Suricata rule import** (L). Translate the common subset (`content`, `pcre`, `flags`, `threshold`, ports/IPs) so community rule sets can be reused.
- [ ] **Anomaly model improvements** (M). Time-of-day/day-of-week seasonality, extra metrics (DNS query volume, first-seen destinations, new listening ports), and per-host "never seen before" peer detection.
- [ ] **Real-time FIM without eBPF** (M). inotify / FSEvents instead of periodic scans, keeping the scan as a periodic reconciliation.
- [x] **MITRE ATT&CK mapping** (S). Technique IDs (`T1046`, `T1110`, ...) in the tags of rules and behaviour detectors, linked from the dashboard.

## 4. Operations

- [x] **Rule hot reload** (S). SIGHUP or `POST /api/rules/reload` (token required) reloads rules and suppressions, all or nothing.
- [ ] **Persistent alert storage** (M). SQLite (or DuckDB) behind the server so history survives restarts beyond the JSON-lines tail and can be queried over longer ranges.
- [ ] **More outputs** (S each). Syslog (RFC 5424), webhooks (Slack/Teams/PagerDuty) with severity routing, and a Prometheus `/metrics` endpoint (packets, drops, alerts by rule).
- [ ] **Alert correlation** (M). Group related alerts into incidents — e.g. scan → brute force → successful login → new persistence from the same source — with a combined severity.
- [x] **Suppression list** (S). `[[detect.suppress]]`: by rule ID or prefix and source, destination or either address.
- [ ] **Higher-throughput capture** (L). Shard the engine by flow hash across threads; AF_PACKET / AF_XDP on Linux for multi-gigabit links.

## 5. Dashboard and API

- [ ] **Authentication** (M). Login (OIDC or a static token) for the dashboard and read API; today it is read-only but unauthenticated and relies on binding to localhost.
- [ ] **Triage workflow** (M). Acknowledge / assign / close alerts, notes, and an "unacknowledged" filter (needs persistent storage).
- [ ] **Time range picker** (S). Last 15 m / 1 h / 24 h / 7 d instead of the fixed 60-minute timeline.
- [ ] **Flow and host views** (M). Per-host page: alerts, top peers, anomaly baseline vs. current; searchable recent flows.
- [ ] **Rule management UI** (M). Browse rules, see hit counts, enable/disable and test a rule against recent traffic.
- [ ] **TLS for the server** (S). Native rustls listener option so forwarders don't need a reverse proxy for encryption in transit.

## 6. Platform support

- [ ] **Windows host agent** (L). Event Log (4625/4624 logons, 4688 process creation), registry Run keys as persistence paths, Npcap for capture.
- [ ] **IPv6 coverage review** (S). Decoding and rules handle IPv6; check the behaviour detectors and synth scenarios exercise it too.

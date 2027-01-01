# Next steps

Roughly in priority order within each section. The `[ ]` items are open; tick them as they land.
Effort: **S** = hours, **M** = a day or two, **L** = a week or more.

## Done: eBPF process events

`[agent.process] ebpf = "auto"` (the default) loads `crates/ids-host/bpf/process.o` on Linux and reports every program as it starts; `true` fails without it, `false` polls. Decisions, for the connection events that come next:

- **`sched_process_exec`, as a raw tracepoint.** It fires once a program has loaded, in the new program, so failed `execve` calls never appear. A raw tracepoint attaches through `bpf()` alone; an ordinary one needs `perf_event_open`, which Debian refuses without `CAP_SYS_ADMIN` (`perf_event_paranoid = 3`).
- **Arguments from the new process's memory** (`mm->arg_start..arg_end`), which the kernel has just written. Reading them from the caller on the way into `execve` failed for most programs (`EFAULT`): pages the child has not touched since `fork` cannot be read from eBPF.
- **Offsets from the kernel's BTF, not CO-RE.** aya cannot relocate field accesses in Rust eBPF programs, so `crates/ids-host/src/btf.rs` finds the offsets and they are set as globals when loading. Tracepoint record layouts differ too: Red Hat's common header is 4 bytes longer.
- **aya 0.16 with aya-ebpf 0.2.1** (aya needs Rust 1.98, the minimum since January 2027). The object is committed (`make ebpf`), checked by CI.

Tested in the Lima VMs (below), with the agent under the systemd unit:

- [x] Rocky 9 (5.14) and Debian 12 (6.1) load it, SELinux enforcing on Rocky
- [x] a program in `/tmp` that runs for 1 ms raises `HOST-2003`, also when run as `./idsflash`
- [x] `sudo -u idstest bash -c '... curl ... | sh'` raises `HOST-2002` for both `sudo` and `bash`, with parent, user and full arguments
- [x] a failed exec (`sudo /tmp/nonexistent`) is not reported
- [x] 5,000 programs in 1.5 s: all 5,000 reported on both, none lost
- [x] arguments over 4 KB end in `...`
- [x] not root: falls back to polling with a warning saying why; `ebpf = true` then refuses to start; `ebpf = false` polls

## Done: journald support

`[agent.logs] journal = "auto"` (the default) follows `journalctl --output=json` when systemd runs, and stops following `auth.log` and `secure`, which hold the same lines. Without a journal or an auth log, the agent warns that logins are not monitored.

What journald records about the sender decides which lines may count as logins, because anyone can write a fake sshd line with `logger`:

- **sshd:** only lines from root, from a process named like sshd (`sshd`, `sshd-session`, `sshd-auth`). journald may lose the name of a process that exits quickly; then the identifier must fit.
- **sudo and su:** these log as the user who ran them (`_UID=1000`), so the executable is checked instead: `/usr/bin/sudo` or `/usr/bin/su`, in a directory only root can write. A process that logs and then quickly runs the real `su` could still fake *failures*, never a successful login.

Tested on Debian 12 (no rsyslog) and Rocky 9 (journal and `secure`) in Lima VMs, with `ids agent` running under `systemd-run`:

- [x] six refused keys from one address raise `BHV-AUTH-FAILURES` on the fifth
- [x] a successful login after that raises `BHV-AUTH-COMPROMISE` ("after 6 failures")
- [x] failed `sudo` raises `HOST-2032` once per attempt, and failed `su` counts once per attempt (the alert fires on the fifth)
- [x] `logger -t sshd` raises nothing, as an ordinary user or as root
- [x] the same on Rocky 9, with no login counted twice
- [x] `systemctl stop ids-test` ends `journalctl` too, without a spurious "exited" warning
- [x] with `journal = false`, Rocky follows `secure` and Debian warns that logins are not monitored

The VMs are kept for the next round (`limactl list`), created without mounting the Mac's disk (`--mount-none`); copy the binary in with `limactl copy target/linux/ids ids-debian12:/tmp/ids`. Lima set-up as before:

```sh
limactl start -y --name ids-debian12 --cpus 4 --memory 4 --disk 20 --vm-type vz \
    --containerd none --mount-none --network vzNAT template:debian-12
limactl start -y --name ids-rocky9   --cpus 4 --memory 4 --disk 20 --vm-type vz \
    --containerd none --mount-none --network vzNAT template:rocky-9
make linux                                        # target/linux/ids runs in both
```

Left for later:

- [x] **Resume the journal after a restart** (S). The last `__CURSOR` read is saved in `journal-cursor` next to the FIM baseline, and journalctl starts `--after-cursor` it. Tested on Debian 12 and Rocky 9: failures logged while the agent was stopped raise an alert when it starts.

## Next up

The order agreed for Linux, and what is already decided:

1. ~~**systemd unit.**~~ Done: `packaging/systemd/` (sensor per interface, agent, server), `packaging/install-systemd.sh`, private state directories, and alert logs and baselines created owner-only. Tested on Debian 12 and Rocky 9 (SELinux enforcing).
2. ~~**eBPF process events.**~~ Done; see above.
3. ~~**eBPF connection events.**~~ Done; see above. Not yet: UDP and incoming connections, and connection events for host rules (an agent `HostEvent` per connection).
4. ~~**Capture on several interfaces.**~~ Done; see above.

The collector's list of remote sensors is capped at 1024, dropping the one heard from least recently.

## 1. Linux first

`ids` is meant to run on Linux machines; macOS is for development. In this order:

- [x] **One build for every distribution** (S). `make linux` builds on AlmaLinux 8 with libpcap linked in; CI runs it on Rocky Linux 9 and 10, Amazon Linux 2023, and Debian 12 and 13.
- [x] **Run the sensor and host agent as root on Linux** (S). Done on Debian 12 and Rocky 9 under the systemd units: live capture, SSH login failures from the journal and `/var/log/secure`, and FIM hashing `/etc/shadow` and `/etc/sudoers`.
- [x] **journald reader** (S). Logins from the systemd journal (`journal = "auto"`), so Debian 12 and Amazon Linux 2023, which write no `auth.log` or `secure` by default, are covered.
- [x] **eBPF process events** (M). Every program as it starts, with its arguments, instead of a poll every 2 s; polling where eBPF is not available.
- [x] **eBPF connection events** (M). The sensor names the process, user, systemd unit and container behind each outgoing TCP connection in network alerts (`[sensor] processes`). Containers on a bridge network are matched by remote address and time (`translated`). Tested on Debian 12 and Rocky 9, with podman.
- [x] **Capture on several interfaces** (M). `interface = ["eth0", "br-*"]` or `-i eth0,docker0`, with patterns matching interfaces as they appear, per-interface filters, copies seen on two interfaces left out, and an `ids-sensor` unit for the config's list. Tested on Rocky 9 with podman.
- [x] **systemd units** (S). `ids-sensor@IFACE`, `ids-agent` and `ids-server` in `packaging/systemd/`, hardened (`systemd-analyze security` 1.5–2.6), installed by `packaging/install-systemd.sh`.
- [ ] **Packages** (M). `.deb` and `.rpm` with the units (in `/usr/lib/systemd/system`, the binary in `/usr/bin`). The container image is done (`packaging/Containerfile`, `make image`) but not published: push it to a registry from `release.yml`.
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
- [ ] **Anomaly model improvements** (M). Time-of-day/day-of-week seasonality, extra metrics (DNS query volume, first-seen destinations (done for workloads in Kubernetes: `ANOM-NEW-DST`), new listening ports), and per-host "never seen before" peer detection.
- [ ] **Real-time FIM without eBPF** (M). inotify / FSEvents instead of periodic scans, keeping the scan as a periodic reconciliation.
- [x] **MITRE ATT&CK mapping** (S). Technique IDs (`T1046`, `T1110`, ...) in the tags of rules and behaviour detectors, linked from the dashboard.

## 4. Operations

- [x] **Rule hot reload** (S). SIGHUP or `POST /api/rules/reload` (token required) reloads rules and suppressions, all or nothing.
- [ ] **Telemetry and retrohunting** (L). Detection stays at the edge; sensors and agents also stream summarised events to a store, and `ids hunt` searches or replays rules over them. Design and phases: [docs/design/telemetry-and-retrohunting.md](docs/design/telemetry-and-retrohunting.md).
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

- [ ] **Kubernetes** (L). An agent DaemonSet alongside any CNI, pod identity from cgroups and the API on alerts and records, a Helm chart, and Cilium's Hubble as an input. Design and phases: [docs/design/kubernetes.md](docs/design/kubernetes.md). Phases 1 (pod identity) and 2 (the image, the chart and `make kind-test` on kindnet and Calico in CI) are done; phase 3 is under way: addresses are named (`src_k8s`, `dst_k8s`): by the agent for its node's pods and Services, by the collector for pods on other nodes. Suppressions take names in Kubernetes, and a collector applies its own; pods are profiled by workload for anomalies, and a workload connecting somewhere new raises `ANOM-NEW-DST`. Left in phase 3: Kubernetes fields in rules (names are added after detection), and faster adapting after a rollout.
- [ ] **Windows host agent** (L). Event Log (4625/4624 logons, 4688 process creation), registry Run keys as persistence paths, Npcap for capture.
- [ ] **IPv6 coverage review** (S). Decoding and rules handle IPv6; check the behaviour detectors and synth scenarios exercise it too.

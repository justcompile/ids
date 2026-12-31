# ids — network and host intrusion detection

`ids` is an intrusion detection system written in Rust. A single binary can act as:

- a **network sensor** that captures live traffic (libpcap) or reads pcap/pcapng files
- a **host agent** that monitors file integrity, authentication logs and new processes
- a **collector with a web dashboard** that receives alerts from any number of sensors and agents

Three detection methods run over the same event stream:

| Method | What it catches |
|---|---|
| **Signatures** | YAML rules matching packet headers, TCP flags, payload content/regex, parsed HTTP, DNS and TLS fields (server name and JA4 fingerprint, from TLS over TCP and from QUIC/HTTP/3), or host event fields. 47 rules ship in `rules/`. |
| **Behaviour** | Port scans and host sweeps, SYN floods, brute force, DNS tunnelling, C2 beaconing, conflicting TCP retransmissions (IDS evasion), authentication failure bursts ("success after failures"), file integrity and persistence changes. |
| **Threat intel** | Lists of known-bad addresses, networks, domains and JA4 fingerprints, from files or HTTPS feeds, refreshed while running and matched against connections, DNS lookups, TLS server names and HTTP hosts. |
| **Anomaly** | Per-host EWMA baselines of outbound bytes, packets, connections and fan-out (per workload, for pods in Kubernetes); flags large z-score deviations and names the busiest peers and ports. The baseline can be learned from a capture and saved. |

Alerts are EVE-style JSON lines, so you can ship them to Loki, Elastic, Splunk or any SIEM, and they stream live to the dashboard. When the source looked the destination up in DNS, alerts carry the name as `dst_name`, so a beacon to a bare address still says which domain it belongs to.

![dashboard](docs/dashboard.png)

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

## Running it for real

### Network sensor

Live capture needs root, or read access to `/dev/bpf*` on macOS.

```sh
ids interfaces                                # list capture interfaces
sudo ids sensor -i en0                        # alerts to console + alerts.jsonl
sudo ids sensor -i eth0 --bpf "not port 22"   # with a capture filter
sudo ids sensor -i eth0,docker0,'br-*'        # several interfaces
```

On a container host, traffic between containers stays on their bridge (`docker0`, `br-…`, `podman0`, `cni0`) and never reaches `eth0`, so capture there too. `-i` takes several names, separated by commas or repeated, as does `interface = [...]` in `[sensor]`. A name with `*` or `?` is a pattern, and also matches interfaces created later. The sensor looks for new ones as soon as the kernel reports an interface added (on Linux; also every 10 s), so a pod's interface is usually captured before its programs start. It opens a named interface again if it goes away and comes back (`docker0` while Docker restarts). Patterns skip the loopback and pseudo-interfaces such as `any`; name those to capture them.

A packet seen on several interfaces, such as a container's veth and its bridge, is analysed once: copies seen on another interface within 50 ms are left out. `[sensor.filters]` sets a capture filter for some interfaces in place of `bpf`, by name or pattern:

```toml
[sensor]
interface = ["eth0", "br-*"]
[sensor.filters]
"br-*" = "not port 53"
```

On Linux the sensor also names the process on its own host behind each TCP connection it makes. The process ID, name, executable, user, systemd unit and container are added to network alerts as `process`:

```
[HIGH] NET-1010 SQL injection attempt (signature) 10.0.0.5:47620 -> 10.0.0.9:8080 [tcp] by sshd[3213] (exe python3.9) as www-data in nginx.service
```

The kernel reports each connection as it is made, through eBPF. That needs root or `CAP_BPF` and `CAP_PERFMON`, and Linux 5.8 or later with BTF. With `processes = "auto"` in `[sensor]` (the default) the sensor goes without where that is not possible; `true` makes it fail instead, and `false` turns it off. A process that renames itself is still recognised by its executable (`exe`), as above.

### Host agent

```sh
sudo ids agent    # root lets it read /etc/sudoers, the journal or auth logs, all processes
```

The agent watches the following:

- **File integrity:** SHA-256, mode and ownership of `/etc/passwd`, `/etc/sudoers`, `~/.ssh`, and similar files. As root on Linux, `~/` covers every account's home directory. On its first run it records a silent baseline.
- **Persistence locations:** LaunchAgents and LaunchDaemons on macOS; cron, systemd units and `rc.local` on Linux.
- **Authentication logs:** on Linux with systemd, the journal (`journalctl`), so it works on systems that write no log files, such as a default Debian 12 or Amazon Linux 2023. A login counts only when the journal shows it came from the real sshd (running as root), sudo or su (their executable in `/usr/bin` or similar): anyone can write a fake sshd line with `logger`. The agent remembers where it stopped reading (`journal-cursor`), so logins logged while it was stopped are read when it starts again. Without systemd, or with `journal = false` in `[agent.logs]`, it follows `/var/log/auth.log` or `/var/log/secure`. If there is neither, it warns that logins are not monitored. On macOS it reads `log stream` for sshd, sudo, su and Screen Sharing.
- **New processes:** command lines are checked against host rules such as reverse shells, download-and-execute, and disabling security controls. On Linux, as root, the kernel reports every program as it starts, through eBPF, so even one that runs for a millisecond is seen with its arguments. Elsewhere, or with `ebpf = false` in `[agent.process]`, the process table is read every 2 s.

### All in one process

```sh
sudo ids serve --sensor en0 --agent
```

### Distributed

Run one collector, and point any number of sensors and agents at it:

```sh
# collector (dashboard + ingest API)
ids serve --listen 0.0.0.0:8080 --token "$IDS_TOKEN"

# on each network tap / host
sudo IDS_TOKEN=... ids sensor -i eth0 --forward http://collector:8080
sudo IDS_TOKEN=... ids agent --forward http://collector:8080
```

Forwarders send alerts in batches and a heartbeat with engine statistics every 10 s. While the collector is unreachable they buffer up to 10,000 alerts and retry with back-off. `https://` URLs work as well.

### As systemd services (Linux)

```sh
make linux                                        # or download a release binary
sudo packaging/install-systemd.sh target/linux/ids
sudoedit /etc/ids/ids.toml                        # HOME_NET at least
sudo systemctl enable --now ids-sensor@eth0       # sensor on eth0, or:
sudo systemctl enable --now ids-sensor            # on [sensor] interface = [...]
sudo systemctl enable --now ids-agent
sudo systemctl enable --now ids-server            # dashboard and collector
```

The script installs the binary in `/usr/local/bin` (a second argument changes the prefix). It also installs the rules in `/etc/ids/rules`, and `/etc/ids/ids.toml` if there is none (mode `0640`, group `ids`, because it may hold tokens). Finally it creates an `ids` system user and installs the units. Running it again upgrades the binary, units and shipped rules; your own rule files and config are kept.

| Unit | Runs as | Can |
|---|---|---|
| `ids-sensor@IFACE`, `ids-sensor` | `ids` | capture packets (`CAP_NET_RAW`), and see which process makes each connection through eBPF (`CAP_BPF`, `CAP_PERFMON`) |
| `ids-agent` | root | read every file and process (`CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`), and watch programs start through eBPF (`CAP_BPF`, `CAP_PERFMON`); the file system is read-only to it |
| `ids-server` | `ids` | listen on `server.listen` (a port below 1024 needs `CAP_NET_BIND_SERVICE` added) |

- **Where things are kept:** each unit keeps its alerts, baselines and downloaded threat lists in its own `/var/lib/ids/<unit>/` (`sensor-eth0`, `sensor`, `agent`, `server`), readable by its user only. Alerts are also in the journal: `journalctl -u ids-agent`.
- **Hardening:** `ProtectSystem=strict`, a system-call filter, no new privileges. `systemd-analyze security` rates each unit "OK" (1.5 to 2.6), and they run under SELinux on Rocky 9 without denials.
- **Changes:** `systemctl reload` applies rule and suppression changes; other config changes need `systemctl restart`.

### On Kubernetes

```sh
make image                                     # localhost/ids:dev, from target/linux/ids
kind load docker-image localhost/ids:dev       # or push it to your registry
helm install ids deploy/helm/ids --namespace ids --create-namespace
kubectl -n ids port-forward svc/ids-collector 8080   # the dashboard
```

The chart in `deploy/helm/ids` runs ids alongside any CNI. It runs a collector (a Deployment with the dashboard, reachable only in the cluster), and an agent DaemonSet on every node. Each agent pod has two containers with the systemd units' privileges:

| Container | Does | Can |
|---|---|---|
| `host` | programs started in any pod or on the node (eBPF), the node's files and logins; names this node's pods and the Services from the API | `DAC_READ_SEARCH`, `SYS_PTRACE`, `BPF`, `PERFMON`; the node's file system read-only at `/host` (`[agent] root`); `get`, `list` and `watch` on pods |
| `network` | captures the node's pod interfaces, and names the process and container behind each connection | `NET_RAW`, `BPF`, `PERFMON`; neither the node's files nor any credentials |

Both use the node's process and network namespaces, so the namespace must allow privileged pods (`pod-security.kubernetes.io/enforce: privileged`). Set `agent.network.interfaces` for the CNI: `veth*` (kindnet, the default), `cali*` (Calico), `lxc*` (Cilium) or `cni0` (Flannel). `make image kind-test` checks the whole thing on a two-node kind cluster (`CNI=calico` for one with Calico), and CI runs both.

Network alerts name the pod or Service behind each address at the time (`src_k8s`, `dst_k8s`): `NET-1004 … 10.244.0.6:59050 (pod default/ids-probe) -> 10.96.108.31:8080 (service ids/ids-collector)`. Each agent names its node's pods and every Service. The collector watches every pod in the cluster (`collector.podNames`) and names, in the alerts sent to it, the pods on other nodes. An alert that may name a pod whose address the API has not given yet, one that has only just started, is held back for up to 5 s for it. Alerts about a process in a pod name it: `HOST-2003 … by probe[4242] (exe /tmp/probe) as root in pod shop/checkout-7d9c5-x2f4q (container app)`, with its workload (`Deployment/checkout`) in the JSON. Only the `host` container has an API token (`agent.podNames`, on by default): the `network` container asks it for names over a Unix socket in a volume the two share (`[kubernetes] socket`). What comes next is in [docs/design/kubernetes.md](docs/design/kubernetes.md).

Whichever way ids runs, it creates its alert log and baselines readable by their owner only, because alerts quote log lines and the file-integrity baseline lists the system's sensitive files. An existing file keeps its permissions, for example if a log shipper was given access.

## Rules

Rules are YAML files with one rule per list item. A rule has either a `network:` section or a `host:` section.

```yaml
- id: NET-1010
  title: SQL injection attempt
  severity: high                 # info | low | medium | high | critical
  tags: [web, sqli, T1190]       # T… = MITRE ATT&CK technique
  network:
    proto: tcp
    dst_ip: $HOME_NET            # any | CIDR | !CIDR | $VAR | lists
    http:
      uri: '(?i)union(\s|%20|\+)+select'

- id: NET-1001
  title: TCP NULL scan
  severity: medium
  network: { proto: tcp, flags: "0" }
  threshold: { count: 1, seconds: 60, track: by_src, type: limit }

- id: HOST-2001
  title: Reverse shell process
  severity: critical
  host:
    event: process               # process | file | auth | log
    match: { cmdline: 'bash\s+-i\s+>&\s*/dev/tcp/' }
    exclude: { user: '^backup$' }
```

The network match keys are:

- `proto`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `port`
- `flags` (Snort-style: `S`, `SA`, `S+`, `FR*`, `0`)
- `content`, with `|0d 0a|` for hex bytes, plus `nocase`
- `regex`, `min_payload`, `max_payload`
- `http`: `method`, `uri`, `host`, `user_agent`, `header`
- `dns`: `query`, `qtype`
- `tls`: `sni`, `ja4`, `alpn`, matched against the TLS ClientHello on any TCP port (including ones split over several segments) and in QUIC Initial packets on any UDP port. QUIC fingerprints start with `q`, so `ja4: '^q'` matches only HTTP/3 and other QUIC connections. `ech: true` matches ClientHellos offering Encrypted Client Hello

The full reference is at the top of [`rules/network.yaml`](rules/network.yaml) and [`rules/host.yaml`](rules/host.yaml).

```sh
ids rules check                  # compile everything, exit non-zero on error
ids rules list
ids --rules my-rules/ pcap x.pcap
```

Errors name the file, the rule and the problem. For example: `rules/x.yaml: rule NET-9: 'flags' requires proto: tcp`.

Tags that are [MITRE ATT&CK](https://attack.mitre.org/) technique IDs, such as `T1046` or `T1059.004`, link to the technique in the dashboard, and searching for one there finds its alerts. The shipped rules and the behaviour detectors carry them wherever a technique fits.

### Suppressing known noise

To silence a source you know about without disabling the rule for everyone, add a suppression to the config:

```toml
[[detect.suppress]]
rules = ["BHV-BEACON", "NET-107*"]   # rule ids, or prefixes ending in *
src = ["192.168.1.20"]               # also: dst, or ip for either side
reason = "NAS checks for updates every 5 minutes"
```

All conditions of an entry must hold, and one that would silence everything is an error. Addresses use the rule syntax (CIDR, `!`, `$HOME_NET`). Suppressed alerts are dropped before the log, the console and forwarding; the engine statistics count them as `suppressed`.

In Kubernetes, entries can name pods and Services instead of addresses, which change as pods come and go:

```toml
[[detect.suppress]]
rules = ["NET-2*"]
k8s = { namespace = ["kube-system"] }               # any of the alert's names
reason = "the cluster's own DNS and metrics traffic"

[[detect.suppress]]
src_k8s = { workload = ["Deployment/prometheus"] }  # also dst_k8s, process_k8s
dst_k8s = { namespace = ["shop"], pod = ["web-*"] } # namespace, pod, workload, service, container
reason = "scrapes every pod's /metrics"
```

These are checked once the alert has been named (`src_k8s`, `dst_k8s`, `process.k8s`); an alert without the names doesn't match. The others are checked as alerts are raised, before rate limits count them.

A suppression applies in the process that raises the alert, and a collector (`serve`) also applies its own to the alerts sent to it, once it has named pods on other nodes. With the Helm chart, list them in `suppress` in the values; the agents and the collector all apply them.

### Reloading

A running `sensor`, `agent` or `serve` picks up edited rules and suppressions without losing its flows, baselines or rate limits:

```sh
sudo pkill -HUP -x ids                       # any mode
curl -X POST -H "Authorization: Bearer $IDS_TOKEN" http://127.0.0.1:8080/api/rules/reload   # serve
```

If anything fails to load, the error is reported and the current rules stay in place. Other settings, including `[detect.vars]`, need a restart. The endpoint reloads the engine inside `serve` and the suppressions it applies to what is sent to it, not remote sensors, and only works when a token is configured.

## Anomaly baselines

By default each host is profiled live, and alerts start after a warm-up of 15 one-minute buckets. To skip the warm-up, train a baseline on known-good traffic and reuse it:

```sh
ids pcap normal-week.pcap --learn --baseline baseline.json
sudo ids sensor -i eth0 --baseline baseline.json   # updated and re-saved every 5 minutes
```

In Kubernetes, where pods come and go and their addresses are reused, a pod is profiled as part of its **workload** instead (`shop/Deployment/checkout`): every replica adds a sample a minute to one baseline, so a new pod is judged from its first minute, and scaling from 3 replicas to 10 is not itself anomalous. A CronJob's Jobs share the CronJob's baseline; bare pods and one-off Jobs, their namespace's. Alerts say which baseline they were judged against (`baseline` in the details). This needs pods named ([On Kubernetes](#on-kubernetes)); other addresses, such as the nodes', keep a baseline each. Workload baselines are saved with the others, so they survive restarts.

## Threat intel

Add lists to `[detect.intel]` in the config. Each is a local file (`path`) or an HTTPS download (`url`) with one indicator per line. ids recognises the kind of each line, so one list can mix them:

```
# comments after # or ;
203.0.113.7                              address
198.51.100.0/24 ; SBL123                 network
0.0.0.0 bad.example                      hosts-file line: the domain
bad.example                              domain (and its subdomains)
t13d1516h2_8daaf6152771_02713d6af862     JA4 fingerprint
```

```toml
[[detect.intel.lists]]
name = "feodo"
url = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
severity = "high"
```

- **What matches.** Addresses and networks are checked against the remote end of each new connection: addresses inside `$HOME_NET`, and local-only ones (`0.0.0.0/8`, link-local, CGNAT, multicast), never match, so bogon lists such as FireHOL level 1 are safe. Domains are checked against DNS queries, TLS and QUIC server names and HTTP `Host` headers; JA4 fingerprints against ClientHellos.
- **Alerts.** `INTEL-IP`, `INTEL-DOMAIN` and `INTEL-JA4`, with the list's severity, tags `intel` and the list name, and `details.intel` giving the list, the indicator as listed and what matched it. Each host raises one alert per indicator per `alert_every_secs` (an hour).
- **Updates.** A running `sensor` or `serve` downloads lists older than `refresh_secs` (6 hours), and reloads any list file that changed, checking once a minute. Copies are kept in `cache_dir`, so a restart works offline. `ids pcap` uses the cached copies.
- **Commands.** `ids intel update` downloads every list now, `ids intel list` shows what each holds, and `ids intel lookup 203.0.113.7 bad.example` checks values against them.
- **abuse.ch.** Feodo Tracker needs no key. Since 21 October 2026, URLhaus and ThreatFox exports need a free Auth-Key, which goes in the export URL; ids never prints a list's URL, but keep the config private.

## Configuration

Every setting has a default, so no configuration file is required. `./ids.toml` is picked up automatically if present; otherwise pass `--config`.

- [`config/ids.example.toml`](config/ids.example.toml) documents every key.
- `ids config` prints the effective configuration.
- The most useful knobs are `[detect.vars] HOME_NET`, the per-detector thresholds, `general.min_severity`, and the agent's watched paths.

## Alert format

```json
{
  "id": "1dfb5bdb-4734-4577-9a08-e84e79825746",
  "timestamp": "2026-12-17T23:26:21.038759Z",
  "event_type": "alert",
  "sensor": "edge-1",
  "source": "network",
  "kind": "signature",
  "severity": "high",
  "rule_id": "NET-1010",
  "title": "SQL injection attempt",
  "src_ip": "203.0.113.77", "src_port": 37069,
  "dst_ip": "10.0.0.10", "dst_port": 80,
  "proto": "tcp",
  "tags": ["web", "sqli", "initial-access", "T1190"],
  "process": { "pid": 3213, "name": "curl", "exe": "curl", "user": "deploy",
               "unit": "backup.service", "cgroup": "/system.slice/backup.service" },
  "details": {
    "http": { "method": "GET", "uri": "/products.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users--",
              "host": "10.0.0.10", "user_agent": "sqlmap/1.7.2#stable (https://sqlmap.org)" },
    "payload_len": 160,
    "tcp_flags": "PA"
  }
}
```

`process` is present on network alerts about a TCP connection made by a process on the sensor's own host, when the sensor could tell which one (Linux only), and on host alerts about a process. For a process in a container it has `container` (the 12-character ID) instead of `unit`, and in a Kubernetes pod `pod_uid` as well, with `k8s` (`namespace`, `pod`, `container`, `workload`, `node`) where ids can ask the API (`[kubernetes]`). `src_k8s` and `dst_k8s` name the pod (`namespace`, `pod`, `workload`, `node`) or Service (`namespace`, `service`) an address belonged to at the alert's time. Host rules can match these too (`unit`, `container`, `pod_uid` and `cgroup` of a process event). `translated: true` means the connection's address was translated on its way out, as for a container on a bridge network. That process was matched by the remote address and the time alone, so the match is likely but not certain.

## HTTP API

| Endpoint | |
|---|---|
| `GET /` | Dashboard (`?theme=light\|dark`, `?live=0` for a static snapshot) |
| `GET /api/alerts?limit=&severity=&source=&kind=&sensor=&q=` | Newest alerts first; `severity` is a minimum |
| `GET /api/alerts/{id}` | One alert |
| `GET /api/stats?…same filters…` | Counts, 60-minute timeline, top rules and sources, sensors |
| `GET /api/stream` | Server-Sent Events: `alert` events, plus `lagged` if the client fell behind |
| `POST /api/ingest` | Body `{sensor, role, alerts: [...], stats}` (name up to 128 characters, role 32, stats 64 KB); `Authorization: Bearer <token>` when a token is configured. The collector remembers 1024 sensors, dropping the one heard from least recently |
| `POST /api/rules/reload` | Reload rules and suppressions (a collector's, for what is sent to it); needs a configured token. `422` with the reason if they don't load |
| `GET /healthz` | Liveness check |

## Architecture

```
            ┌──────────── ids-net ────────────┐      ┌──────── ids-host ────────┐
 libpcap ──►│ decode → DNS/HTTP parse → flows │      │ FIM · log tail · procs   │
 pcap    ──►│                                 │      │                          │
            └───────────────┬─────────────────┘      └────────────┬─────────────┘
                     Packet │                          HostEvent  │
                            ▼                                     ▼
                     ┌────────────────── ids-detect: Engine ─────────────┐
                     │ signatures · behaviour detectors · anomaly EWMA   │
                     └──────────────────────────┬────────────────────────┘
                                          Alert │
                   ┌────────────────┬──────────┴───────┬──────────────────┐
                   ▼                ▼                  ▼                  ▼
                console      alerts.jsonl     HTTP forwarder ──►  ids-server (axum)
                                                                  REST · SSE · dashboard
```

| Crate | Purpose |
|---|---|
| `ids-core` | Alert and host-event types, configuration, sinks (console, JSON-lines, HTTP forwarder) |
| `ids-net` | Frame decoding (Ethernet, raw IP, BSD loopback, Linux SLL/SLL2, VLAN, IPv4/IPv6), DNS and HTTP parsers, flow table, pcap/pcapng reader, live capture (`live` feature), traffic synthesiser |
| `ids-detect` | Rule compiler and matcher, thresholds, behaviour detectors, anomaly detector, engine |
| `ids-host` | File integrity scanner, rotation-aware log tailer, auth-line parser, process monitor, agent |
| `ids-server` | In-memory alert store, filtered stats, SSE, ingest API, embedded dashboard |
| `ids-cli` | The `ids` binary |

The engine is single-threaded and uses packet timestamps rather than wall-clock time, so replaying a pcap behaves exactly like live traffic. `ids pcap` runs at about 1.1 million packets/s on an Apple M4 Pro laptop (see [Benchmarks](#benchmarks)). In live mode, capture runs on its own thread; if the engine falls behind, packets are dropped rather than stalling capture, and the dropped packets are counted and reported.

Memory is bounded. Ordinary traffic needs about 30 MB; every per-host, per-flow and per-name table has a cap, so a flood of spoofed addresses levels off at about 370 MB. A full table drops the entries with the least evidence first, so a flood does not push out a beacon that is building up. The engine statistics list what each table holds as `tracked`.

## Limitations

- **Threat intel is plain text only.** STIX/TAXII feeds and CSV or JSON exports are not read; convert them to one indicator per line.
- **Short captures hide payloads.** Packets cut by a small snaplen (`tcpdump -s 96`, or a low `sensor.snaplen`) are still analysed for scans, floods, beacons and volume, but content, HTTP and DNS rules only see the bytes that were captured.
- **Streams are inspected in part.** `content` and `regex` rules find matches split over TCP segments, in any order, up to 512 bytes either side of a join. `http` rules see whole requests, including pipelined ones: headers up to 16 KB and the first 8 KB of a body, with chunks put together. Responses are not collected, compressed bodies are not unpacked, and HTTP/2 without TLS is not parsed. Where a segment resends bytes with different content, the first version is the one followed; `BHV-TCP-OVERLAP` reports it if the difference is in the last 512 bytes of the stream.
- **No TLS decryption.** For encrypted traffic, detection relies on metadata: the server name and JA4 fingerprint from the ClientHello (TLS and QUIC), flows, DNS, beaconing and anomalies. Encrypted Client Hello (ECH) hides the real server name behind a public one (`sni` is then e.g. `cloudflare-ech.com`); the DNS lookup before the connection usually still names it (`dst_name`), unless the client also uses DNS over HTTPS or TLS, which NET-1073 and NET-1074 flag. Chrome sends a decoy ECH extension on most connections, so `ech: true` alone does not mean the name is hidden.
- **Without eBPF, process monitoring polls** the process table every 2 s, so programs that run for less than that can be missed. That is the case on macOS, on Linux kernels without what it needs (5.8 or later, with BTF; Rocky 8 and Amazon Linux 2 are not supported), and when the agent is not root.
- **Command lines are cut at 4 KB** (with `...` at the end) when eBPF reports them. A program that exits within a few milliseconds and was started by path relative to the current directory, or by `fexecve`, is reported with the path as given (`./x`, `/dev/fd/3`) rather than the full one.
- **Traffic translated between two captured interfaces is analysed twice.** A container's connection to the outside is seen on its bridge with the container's address, and on `eth0` with the host's, so an alert can come from each. Copies are only recognised when the addresses match. A filter on the bridge such as `"br-*" = "src net 172.16.0.0/12 and dst net 172.16.0.0/12"` limits it to traffic between containers. The `any` pseudo-interface sees a packet once for each interface it crosses, and those copies are not recognised either.
- **Only outgoing TCP connections are attributed** to a process in network alerts. UDP traffic (DNS, QUIC) and connections made to the host carry no `process`. A connection that started before the sensor carries none either.
- **The dashboard is read-only but unauthenticated.** It binds to `127.0.0.1` by default. Expose it through a reverse proxy with authentication, and always set `server.token` when ingest is reachable from other machines.

## Development

```sh
make help          # list targets
make check         # fmt check + clippy (with and without libpcap) + tests + rules check
make demo          # build, generate demo.pcap, analyse it
make serve-demo    # dashboard with the demo replayed
make sensor IFACE=en0   # live capture (sudo)
make soak          # memory: a day of traffic, and floods
make bench         # throughput, compared with the previous run
make linux         # build for any Linux distribution, in a container
make linux-test    # run that build on each supported distribution
```

Requires Rust 1.95 or newer (`rust-version` in `Cargo.toml`); on Linux, live capture also needs `libpcap-dev` (`libpcap-devel` on Red Hat-style distributions).

### Linux builds

`make linux` builds `target/linux/ids` with Podman or Docker. It runs on any distribution with glibc 2.28 or newer and needs nothing installed: it is built on AlmaLinux 8, with libpcap linked in, because Debian and Red Hat give the shared library different names. Releases are built the same way. `make linux-test` then checks detection, live capture and a clean stop on Rocky Linux 9 and 10, Amazon Linux 2023, and Debian 12 and 13.

The included libpcap does not get the distribution's security updates; its version is set in `packaging/build-linux.sh`.

### eBPF

The kernel side of the process and connection monitors is in `ebpf/`, a separate crate built for the BPF target. Its compiled objects, `crates/ids-host/bpf/process.o` and `connect.o` (4 and 8 KB), are committed, so building ids needs only stable Rust. After changing `ebpf/`, run `make ebpf`, which builds it in a Debian container with a pinned nightly Rust and bpf-linker, and commit the objects with the change. CI rebuilds them and fails if they differ, then loads them into the runner's kernel as root.

The same objects serve x86_64 and arm64 and every kernel since 5.8. Where the kernel keeps the few fields they read (in `task_struct`, `mm_struct`, `sock` and others) differs between kernels, so ids looks them up in the kernel's BTF (`/sys/kernel/btf/vmlinux`) when loading them. The kernel only lets GPL-compatible programs read its memory, so `ebpf/` is licensed MIT or GPL-2.0, and the objects declare `Dual MIT/GPL`.

### Continuous integration

| Workflow | Runs on | What it does |
|---|---|---|
| `ci.yml` | pushes to `main`, pull requests | `make lint`, `make test` on Ubuntu and macOS, a build on the minimum Rust version, a build plus smoke test without libpcap, the eBPF object rebuilt, compared with the committed one and loaded, and the Linux release build run on every supported distribution (x86_64 and arm64) |
| `fuzz.yml` | changes to `crates/`, `fuzz/` or `rules/`; nightly | On changes, builds every fuzz target and runs it over its seeds (`make fuzz-check`). Nightly, fuzzes every target for 10 minutes in parallel, continuing from the inputs earlier nights found (kept in the Actions cache). Crashing inputs are uploaded as an artifact |
| `security.yml` | dependency changes, Mondays | `cargo audit` against the RustSec advisory database |
| `release.yml` | `v*` tags | Checks the tag matches the crate version, builds Linux x86_64, Linux arm64 and macOS arm64 archives with checksums, publishes a GitHub release |

Dependabot opens weekly grouped PRs for Cargo dependencies and GitHub Actions. To cut a release, bump `version` in `Cargo.toml`, then `git tag v0.2.0 && git push --tags`.

### Benchmarks

`make bench` measures decoding, rule matching by kind of packet, and the whole engine with [Criterion](https://github.com/criterion-rs/criterion.rs) in under a minute. Each run is compared with the previous one on the same machine, and changes over 5% are reported; `make bench BENCH=engine` runs a subset. To check a change, run it on `main` first, then on your branch. CI only checks that the benchmarks compile, because shared runners are too noisy to compare.

One core of an Apple M4 Pro, December 2026, with ordinary synthetic traffic:

| Whole engine, already decoded packets | Packets/s | Per packet |
|---|---|---|
| no rules | 2.46 million | 0.41 µs |
| 40 network rules (32 ship) | 1.32 million | 0.76 µs |
| 400 network rules | 231,000 | 4.3 µs |
| 40 rules, bulk transfer in plaintext | 405,000 | 2.5 µs |

Every rule is tried on every packet, so cost grows with the number of rules. Unencrypted streams cost more because rules also search across the joins between segments; TLS connections are skipped.

### Fuzzing

Everything that reads bytes from the network or a capture file has a [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) target in `fuzz/`: `capture` (pcap and pcapng files), `decode` (single frames of each link type, including ones cut by snaplen), `dns`, `http` (also cut into segments), `tls`, `tls_assembler` (ClientHellos split over segments), `stream` (TCP segments in any order), `quic` (Initial packets, raw and properly encrypted), `engine` (frames and log lines through every detector with the shipped rules), and `intel` (threat-intel lists, which come from downloads). Seeds from the synthetic capture are in `fuzz/seeds/`.

```sh
rustup toolchain install nightly && cargo install cargo-fuzz
make fuzz TARGET=tls FUZZ_SECS=300   # one target
make fuzz-all                        # every target, 60 s each
make fuzz-check                      # every target over its seeds once, as CI does on PRs
```

A crash leaves the input in `fuzz/artifacts/<target>/`. Reproduce it with `cd fuzz && cargo +nightly fuzz run --target $(rustc -vV | sed -n 's/^host: //p') <target> <file>`, then add it as a unit test next to the parser before fixing.

Planned work is tracked in [TODO.md](TODO.md).

The end-to-end test (`crates/ids-detect/tests/end_to_end.rs`) checks two things:

- every synthetic attack scenario is detected by the shipped rules and detectors
- 90 minutes of benign traffic raises nothing

If you change a rule or a threshold, run it.

## Acknowledgements

TLS client fingerprints use [JA4](https://github.com/FoxIO-LLC/ja4) by FoxIO, implemented from its specification (JA4 is BSD 3-Clause licensed). The implementation matches FoxIO's reference output for all 180 ClientHellos in their test captures (137 over TCP, 43 over QUIC). QUIC Initial decryption follows RFC 9001 and RFC 9369 and is tested against their example packets.

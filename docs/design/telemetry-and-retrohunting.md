# Design: telemetry and retrohunting

Status: proposal, for discussion. Nothing here is built yet.

## Summary

Detection stays on each sensor and agent, where it is today. Each one also
**streams the events it already produces**, in summarised form where they
are many, to central storage. A **hunt** runs over that history: a search
for indicators (an IP, a domain, a JA4, a hash), or a rule set replayed
through the same detection engine. A new rule or a late threat-intel list
can then be checked against last week, not only against what happens next.

The work is mostly additive:

- a telemetry stream alongside the alert stream;
- a store at the collector;
- an `ids hunt` command.

The one larger refactor is letting network detectors read flow and
application records as well as packets. It can come last, detector by
detector.

## Goals

- **Hunt over history.** Search past activity for indicators that became
  known later, and replay new host rules (and, later, network rules) over
  it.
- **Investigate an alert.** See what a host did around an alert: the
  process that ran, what it connected to, the logins, the files changed.
- **Correlate across hosts.** For example, one source failing logins on
  many servers, or one process name reaching the same destination from
  many hosts.
- **Keep real-time detection where it is.** It keeps working when the
  collector is unreachable, and adds no round trip.
- **Bounded cost.** Every signal has a volume control. A busy server must
  not be able to flood the collector or fill its own disk.

## Non-goals (for now)

- Moving detection to the centre. The discussion that led here concluded
  that the edge should keep it.
- Shipping packets. A rolling packet capture kept on the sensor, fetched
  on demand, is a possible later addition (see the end of this document).
- Multi-tenancy, agent enrolment and mTLS. These are needed for a hosted
  product, and are listed as a later phase.
- A query language. Hunts are indicator lists, rule files, or SQL over the
  store.

## Today

```
 sensor ──(alerts, stats)──▶ ┐
 agent  ──(alerts, stats)──▶ ├─ ids serve: keeps the last N alerts in memory,
 sensor ──(alerts, stats)──▶ ┘             dashboard, /api/ingest
```

Each sensor and agent runs the whole engine (`ids-detect`). Only alerts and
heartbeat stats reach the collector, through `ForwardSink` (HTTP JSON
batches of up to 200, every second). When the collector is unreachable,
up to 10,000 alerts wait in memory, and the oldest are dropped first.

What the edge already produces and throws away after detection:

| Where | What | In code |
|---|---|---|
| agent | process starts: pid, ppid, name, exe, cmdline, user | `HostEvent::ProcessStart` |
| agent | file changes, with old and new SHA-256 | `HostEvent::FileChange` |
| agent | logins, successes and failures | `HostEvent::Auth` |
| agent | the log lines they came from | `HostEvent::LogLine` |
| sensor | flows: endpoints, packets and bytes each way, SYN/SYN-ACK seen, closed, first and last time | `ids_net::Flow`, removed by `FlowTable::expire` |
| sensor | DNS messages: questions, answers, rcode | `AppLayer::Dns` |
| sensor | HTTP requests: method, URI, host, user agent, headers | `AppLayer::Http` |
| sensor | TLS and QUIC ClientHellos: SNI, ALPN, version, JA4, ECH | `AppLayer::Tls`, `InitialAssembler` |
| sensor | the process behind each outgoing TCP connection: pid, exe, user, unit, container | `connections::ConnTable` (eBPF) |

`HostEvent` already serialises to JSON (serde, tagged by `type`).
`Flow` has serde too.

## Proposal

```
 edge (each sensor and agent)                     collector (ids serve)

 capture, eBPF, logs, FIM                         /api/ingest  alerts, as today
   ├─▶ engine ─▶ alerts ───────────────────────▶
   └─▶ telemetry: summarise, redact,              /api/events  telemetry batches
       spool to disk ──▶ [ids relay, optional] ─▶      └─▶ store: Parquet by
                                                            signal / day / host
                                                  ids hunt     indicators: queries
                                                               rules: replayed
                                                               through the engine
```

### Records

Every record has an envelope:

| Field | Meaning |
|---|---|
| `v` | schema version |
| `host` | the sending host's name. Events carry no host identity today |
| `source` | the sensor or agent name, as in alerts (`sensor`) |
| `ts` | when it happened, at the edge |
| `seq` | per source, increasing: for deduplication and spotting gaps |
| `kind` | `process`, `file`, `auth`, `log`, `conn`, `flow`, `dns`, `http`, `tls` |

The bodies:

- **`process`** is `HostEvent::ProcessStart`, plus `container` and `unit`
  (from the cgroup, as for connections), plus `exe_sha256` (see the gaps
  below).
- **`file`**, **`auth`** and **`log`** are the `HostEvent`s as they are.
- **`conn`** is the process behind outgoing connections, summarised. For
  each minute and each (exe, user, container, remote IP, remote port,
  protocol), one record holds a count and the first and last time it was
  seen. It is the pivot that answers "which process ever talked to this
  address".
- **`flow`** is an expired `Flow`, plus the process when known. Outgoing
  flows are kept whole. Incoming flows to a listening service are
  summarised: per 5 minutes and per (client IP, service), a count, bytes
  each way, and the first and last time.
- **`dns`** is one record per answered query: client, name, type, rcode
  and answers. The sensor already pairs answers to clients for
  `dst_name`.
- **`http`** is one record per request: method, host, URI, user agent and
  selected headers. The body is not kept, and responses are not parsed
  today.
- **`tls`** is one record per ClientHello (TLS or QUIC): SNI, ALPN,
  version, JA4 and ECH.

### Volume

These are estimates to be measured in phase 0, not commitments. They are
per server per day, compressed, with records of roughly 150–400 bytes as
JSON and zstd compressing them about 10 times.

| Signal | Quiet server | Busy server | Control |
|---|---|---|---|
| process | 10k → < 1 MB | 500k (cron, scripts, CI) → ~15 MB | per-exe allow list for known-noisy programs |
| file, auth | KB | KB–MB | none needed |
| log | KB | depends on what is added | auth lines only by default; others opt-in per source |
| conn (summarised) | < 1 MB | ~10–50 MB | summary window |
| flow | MBs | **GBs**: 2,000 connections/s inbound is ~170M flows/day before summarising | inbound summarised; per-source rate cap, with a count of what was dropped |
| dns, http, tls | MBs | 100s of MB | per-signal toggles; optional sampling of repeats |

Flows on busy servers are the one place where volume decides the design.
Hence inbound summaries, a rate cap whose overflow is counted rather than
silently lost, and per-signal switches. Every control appears in the
sensor's stats, so a gap in the history is visible as a gap.

### Redaction

Command lines and URIs carry secrets: `--password=`, `?token=`, database
URLs. Redaction happens at the edge, before anything is spooled or sent:

- built-in patterns: `password=`, `token=`, `secret=`, `key=`, `Authorization`
  values, `user:pass@` in URLs, AWS key IDs;
- user-supplied regexes in `[telemetry.redact]`;
- a mode that hashes rather than drops a value, so equal values stay
  searchable.

Detection on the edge still sees the full values, as it does today.

### Transport

- **Batches:** JSON Lines, compressed with zstd, to `/api/events`, keeping
  the existing bearer token. A binary format (MessagePack or protobuf) is
  only worth adding once measurements say JSON costs too much CPU.
- **Spool:** an append-only, size-capped directory at the edge (in the
  unit's state directory). Records are deleted once acknowledged, and the
  oldest batches go first when the cap is reached, counted and reported.
  This replaces the 10,000-alert memory buffer for alerts too.
- **Delivery:** at least once. The collector deduplicates on
  (`source`, `seq`) and acknowledges by sequence.
- **Order:** by `seq` within one source. Nothing assumes an order across
  sources.
- **`ids relay`:** optional. It receives batches, spools them and forwards
  them, using the same protocol on both sides. It is for sites where
  servers cannot reach the collector, or where one connection out per site
  is wanted.

### Storage

- **Files:** Parquet, partitioned by `kind/day/host`, written by the
  collector in hourly files. Queries use DuckDB, embedded, with no extra
  service.
- **Retention:** per signal, such as 30 days for flows and 180 days for
  logins and process starts. Expired partitions are deleted by directory.
- **Alerts:** alerts are stored as well. This covers the "persistent alert
  storage" item in TODO.md with the same mechanism.
- **Scale:** at larger scale the same records go into ClickHouse. The
  record schema is the contract, not the store.

### Hunting

`ids hunt` (CLI and API) works in one of two ways.

1. **Indicator hunts.** An intel list in the formats `[detect.intel]`
   reads, run as queries over `flow`, `conn`, `dns`, `http`, `tls`,
   `process` (hashes) and `file` (hashes). These are quick, need no engine,
   and are the most common hunt.
2. **Rule hunts.** A rule file replayed through `ids-detect` over a time
   range, with one engine per host, so that stateful detectors behave as
   they do at the edge.
   - Host rules and host detectors (logins, brute force, file integrity)
     take `HostEvent`s and work unchanged.
   - Network rules on `http:`, `tls:` and `dns:` fields, and the beacon,
     brute force, DNS tunnelling and anomaly detectors, need to accept
     records instead of packets. That is phase 4.
   - Content and regex rules over payloads, SYN floods and TCP overlaps
     cannot be replayed. They need packets.

A hunt's matches are alerts with `"hunt": "<id>"` and the original event
time. They go into the same store, and the dashboard shows them, filtered
apart from real-time alerts.

## Option: one agent per server

Today a server that is monitored fully runs two things:

- **`ids agent`** watches the host: file integrity, logins, and programs
  started. It runs as root, under `ids-agent`.
- **`ids sensor`** watches traffic on the server's own interfaces. It runs
  as the `ids` user, with only `CAP_NET_RAW`, `CAP_BPF` and `CAP_PERFMON`,
  under `ids-sensor@eth0`. It also holds the eBPF connection monitor that
  names the process behind each connection.

In the industry, a *sensor* usually means a network monitoring point, often
on a tap or SPAN port and not on the machine it protects. An *agent* is
software installed on the endpoint. Our sensor on a server is network
monitoring done from the host, which is why it holds a host capability
(the connection monitor), and why it was unclear above where `conn`
records come from.

**The option:** ship one **agent** per server, with a **network module**
for that server's own traffic. Keep **`ids sensor`** for places that see
other machines' traffic: gateways, taps and SPAN ports.

```
 server:    ids agent ─┬─ host module: FIM, logins, programs started
                       ├─ network module: this server's interfaces
                       └─ connection monitor (eBPF)    ─▶ one identity, one
                                                          alert and telemetry
 gateway /  ids sensor ── network only                    stream per server
 tap:
```

For users, this means:

- one package, one unit and one config to install on each server;
- one identity per server in the collector and in the records' `host`;
- one telemetry stream;
- the connection monitor next to the process monitor, so `conn` records
  come from the agent (open question 4).

### Privileges: one install, two processes

Merging naively would run the packet parsers as root, because the agent
needs root for file integrity and the process table. The parsers read
hostile input, so that is the one real cost. They are fuzzed, but
fuzzing reduces risk rather than removing it.

The proposal is **one unit, two processes.** The agent starts its network
module as a child process with:

- the `ids` user;
- `CAP_NET_RAW`, `CAP_BPF` and `CAP_PERFMON` only;
- `NoNewPrivileges`.

That is what the sensor unit grants today. The agent supervises the child
and restarts it if it fails. The two processes talk over a pipe: alerts
and records go up, and rule reloads and stop go down. Users see one agent;
network parsing keeps its current privileges.

There is one consequence. Host and network detection run in separate
engines, as they do today with two units, so no single engine sees both.
Correlation between host and network events happens on alerts and
records: at the collector, or in the parent process. Enrichment, such as
the process behind a connection, already happens in the network process,
and stays there.

### What changes

- **Config:** `[agent.network]`, with the fields `[sensor]` has today
  (interfaces, filters, snaplen, `processes`). `[sensor]` stays for
  `ids sensor`.
- **CLI:** `ids agent` starts the network module when it is enabled.
  `ids sensor` is unchanged. `serve --agent` follows the same config.
- **systemd:** `ids-agent` starts the child with lowered privileges.
  Dropping user and capabilities in the child needs `CAP_SETUID`,
  `CAP_SETGID` and `CAP_SETPCAP` in the parent, or systemd starting it
  instead. That is to be decided by trying both.
  `ids-sensor@`/`ids-sensor` stay for gateways.
- **Names:** alerts' `sensor` field and the collector's `sensors` list
  hold agents too. The JSON field stays `sensor`, for compatibility. The
  docs and dashboard would say "source" and show the role.
- **Packaging:** the `.deb`/`.rpm` item in TODO.md gets simpler: one
  package, with the agent unit enabled and the sensor units installed but
  not enabled.

### When

It is best decided before phase 2, where `conn` records are added, and
before packaging. It does not block phase 1, which only touches host
events.

## Gaps to close on the way

- **Host identity.** Events carry none. The envelope adds it, and rule
  hunts keep one engine per host.
- **Executable hashes.** `ProcessStart` has no hash, so a known-bad binary
  cannot be hunted. Hashing at every exec is too costly. The fix is to hash
  once per (device, inode, mtime, size), cache it, and hash on a thread so
  the event is never held up.
- **Connections live in the sensor.** The eBPF connection monitor runs in
  the sensor, which only uses it to enrich alerts. Either the sensor emits
  `conn` records, or the agent loads the same program. The agent is the
  better home if it runs on every server and the sensor does not. One
  agent per server (above) settles this.
- **Time.** Edge clocks drift. The collector records its own receive time
  next to `ts`, and hunts use `ts`.

## Phases

0. **Measure.** Run a sensor and an agent on a busy box (the VMs under
   load, then a real server) and record CPU, memory, and record rates by
   signal. This fixes the volume table and the summary defaults. Done
   when the table holds measured numbers.
1. **Host telemetry and the store.**
   - The envelope.
   - An agent telemetry sink with redaction and a disk spool.
   - `/api/events`.
   - Parquet writing and retention.
   - `ids hunt --intel` over process and file hashes, and `ids hunt
     --rules` with host rules.

   Done when a host rule written today matches activity from yesterday on
   the VMs.
2. **Connections and executable hashes.** `conn` records from the eBPF
   monitor, and cached `exe_sha256`. Done when a hunt for an IP names the
   process, user and container that reached it last week.
3. **Network records.**
   - `flow` records with inbound summaries and caps.
   - `dns`, `http` and `tls` records from what the parsers produce.
   - Indicator hunts over them.

   Done when a domain, IP or JA4 listed today is found in last week's
   traffic.
4. **Network rule hunts.** Detectors and `http:`/`tls:`/`dns:` rules read
   records, one detector at a time, with the same unit tests fed records.
   Done when the beacon detector finds a beacon in stored flows.
5. **Product infrastructure, when wanted.**
   - `ids relay`.
   - Per-agent identity and mTLS.
   - Multi-tenancy.
   - ClickHouse.

Phases 1 and 2 are a few pull requests each. Phase 3 is similar in size.
Phase 4 is the largest change to existing code. Phase 5 is product
platform work, and should be shaped by who runs it: self-hosted or
hosted.

## Later: packets on demand

Payload rules cannot be replayed from metadata. A sensor could keep a
rolling packet capture, capped by disk and by hours, for example the last
24 hours. An investigation would then fetch the packets for one flow or
one host and time range, rather than every sensor streaming them. This is
independent of the phases above.

## Open questions

1. **Hosted or self-hosted?** This decides when phase 5 is needed, and
   whether the store is embedded (Parquet and DuckDB) or a service.
2. **Retention defaults**, and whether they are set per signal or per
   host group.
3. **Redaction default:** drop or hash, and whether log lines are redacted
   too.
4. **One agent per server?** An agent with a network module, and
   `ids sensor` only for gateways and taps (see the option above). This
   also decides where `conn` records come from.
5. **If so, how are privileges split?** One unit and two processes, as
   proposed. Or two units behind one package, or one root process.
6. **Hunt results:** do they raise notifications, or only appear in the
   dashboard?

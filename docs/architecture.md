# Architecture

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

The engine is single-threaded and uses packet timestamps rather than wall-clock time, so replaying a pcap behaves exactly like live traffic. `ids pcap` runs at about 1.1 million packets/s on an Apple M4 Pro laptop (see [Benchmarks](development.md#benchmarks)). In live mode, capture runs on its own thread; if the engine falls behind, packets are dropped rather than stalling capture, and the dropped packets are counted and reported.

Memory is bounded. Ordinary traffic needs about 30 MB; every per-host, per-flow and per-name table has a cap, so a flood of spoofed addresses levels off at about 370 MB. A full table drops the entries with the least evidence first, so a flood does not push out a beacon that is building up. The engine statistics list what each table holds as `tracked`.

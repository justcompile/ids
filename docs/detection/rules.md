# Rules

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

The full reference is at the top of [`rules/network.yaml`](https://github.com/justcompile/ids/blob/main/rules/network.yaml) and [`rules/host.yaml`](https://github.com/justcompile/ids/blob/main/rules/host.yaml).

```sh
ids rules check                  # compile everything, exit non-zero on error
ids rules list
ids --rules my-rules/ pcap x.pcap
```

Errors name the file, the rule and the problem. For example: `rules/x.yaml: rule NET-9: 'flags' requires proto: tcp`.

Tags that are [MITRE ATT&CK](https://attack.mitre.org/) technique IDs, such as `T1046` or `T1059.004`, link to the technique in the dashboard, and searching for one there finds its alerts. The shipped rules and the behaviour detectors carry them wherever a technique fits.

## Reloading

A running `sensor`, `agent` or `serve` picks up edited rules and suppressions without losing its flows, baselines or rate limits:

```sh
sudo pkill -HUP -x ids                       # any mode
curl -X POST -H "Authorization: Bearer $IDS_TOKEN" http://127.0.0.1:8080/api/rules/reload   # serve
```

If anything fails to load, the error is reported and the current rules stay in place. Other settings, including `[detect.vars]`, need a restart. The endpoint reloads the engine inside `serve` and the suppressions it applies to what is sent to it, not remote sensors, and only works when a token is configured.

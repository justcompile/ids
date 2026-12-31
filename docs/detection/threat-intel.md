# Threat intel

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

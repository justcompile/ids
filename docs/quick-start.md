# Quick start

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

---
layout: home

hero:
  name: ids
  text: Network and host intrusion detection
  tagline: One Rust binary that watches the wire, the host and the cluster, with signatures, behaviour, threat intel and anomaly baselines.
  actions:
    - theme: brand
      text: Quick start
      link: /quick-start
    - theme: alt
      text: Ways to run it
      link: /running/
    - theme: alt
      text: GitHub
      link: https://github.com/justcompile/ids

features:
  - title: Network sensor
    details: Captures live traffic or reads pcap files. Parses HTTP, DNS, TLS and QUIC, fingerprints clients with JA4, and names the process behind each connection through eBPF.
    link: /running/sensor
  - title: Host agent
    details: Watches file integrity, persistence locations, logins from the journal or auth logs, and every program as it starts.
    link: /running/agent
  - title: Collector and dashboard
    details: Receives alerts from any number of sensors and agents, streams them live to a dashboard, and serves them over an HTTP API.
    link: /running/collector
  - title: Four ways to detect
    details: YAML signature rules, behaviour detectors for scans, floods, brute force, tunnelling and beacons, threat-intel lists, and EWMA anomaly baselines.
    link: /detection/rules
  - title: Kubernetes
    details: A Helm chart runs it beside any CNI. Alerts name pods, workloads and Services, and pods are profiled by workload.
    link: /running/kubernetes
  - title: Alerts you can ship
    details: EVE-style JSON lines for Loki, Elastic, Splunk or any SIEM, with the DNS name, process and pod behind each address.
    link: /reference/alerts
---

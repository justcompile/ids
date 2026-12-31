# Ways to run it

One `ids` binary does everything; the command says what it does:

| Command | Runs | Page |
|---|---|---|
| `ids sensor` | captures live traffic and analyses it | [Network sensor](sensor.md) |
| `ids agent` | watches the host's files, logins and processes | [Host agent](agent.md) |
| `ids serve` | the dashboard and a collector for alerts from sensors and agents, optionally with a sensor and agent in the same process | [Collector and dashboard](collector.md) |
| `ids pcap` | analyses capture files offline | [Quick start](../quick-start.md) |

Each prints alerts to the console and writes them to `alerts.jsonl` (see [Alert format](../reference/alerts.md)), and a sensor or agent can forward them to a collector.

On Linux, [systemd units](systemd.md) run each part with only the privileges it needs. On [Kubernetes](kubernetes.md), a Helm chart runs an agent on every node and a collector.

Whichever way ids runs, it creates its alert log and baselines readable by their owner only, because alerts quote log lines and the file-integrity baseline lists the system's sensitive files. An existing file keeps its permissions, for example if a log shipper was given access.

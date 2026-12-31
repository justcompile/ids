# Anomaly baselines

By default each host is profiled live, and alerts start after a warm-up of 15 one-minute buckets. To skip the warm-up, train a baseline on known-good traffic and reuse it:

```sh
ids pcap normal-week.pcap --learn --baseline baseline.json
sudo ids sensor -i eth0 --baseline baseline.json   # updated and re-saved every 5 minutes
```

In Kubernetes, where pods come and go and their addresses are reused, a pod is profiled as part of its **workload** instead (`shop/Deployment/checkout`): every replica adds a sample a minute to one baseline, so a new pod is judged from its first minute, and scaling from 3 replicas to 10 is not itself anomalous. A CronJob's Jobs share the CronJob's baseline; bare pods and one-off Jobs, their namespace's. Alerts say which baseline they were judged against (`baseline` in the details). This needs pods named ([Kubernetes](../running/kubernetes.md)); other addresses, such as the nodes', keep a baseline each. Workload baselines are saved with the others, so they survive restarts.

## Destinations new to a workload

Each workload's destinations are learned as well: everywhere any of its pods has connected to. A destination is named so that it lasts as pods come and go, and includes its port:

| Destination | Named as |
|---|---|
| A pod | its workload: `workload shop/StatefulSet/db 5432/tcp` (bare pods: `namespace shop 80/tcp`) |
| A Service's address | `service shop/api 8080/tcp` |
| Anything else | the name the pod looked up in DNS: `api.example.com 443/tcp`, else the address |

After a day of learning, set by `new_destinations_learn_secs` in `[detect.anomaly]`, a connection to a destination none of the workload's pods has used before raises `ANOM-NEW-DST`. This is a strong sign that a pod is doing something it was not built to do, such as fetching a tool, scanning or calling out. Every new pod of the workload is judged by it from its first connection.

- **One alert a minute at most** per workload, listing what is new (`new_destinations` in the details). Each destination is reported once and then learned.
- **Severity:** medium for a destination outside the cluster, low for one inside it.
- **Too varied to tell:** a workload with more than 512 destinations, such as a proxy or a crawler, is left out, and ids logs that it is.
- **Learning begins** when a workload is first seen, and what was learned is saved with the baselines (`--baseline`, `baseline_path`). Without a saved baseline, learning starts again after a restart. `new_destinations_learn_secs = 0` turns this off.
- **Deployments** that add a dependency raise an alert for it once. Suppress the ones you expect by name, for example `dst_k8s = { service = ["new-api"] }` (see [Suppressions](suppressions.md)).


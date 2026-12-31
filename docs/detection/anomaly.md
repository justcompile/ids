# Anomaly baselines

By default each host is profiled live, and alerts start after a warm-up of 15 one-minute buckets. To skip the warm-up, train a baseline on known-good traffic and reuse it:

```sh
ids pcap normal-week.pcap --learn --baseline baseline.json
sudo ids sensor -i eth0 --baseline baseline.json   # updated and re-saved every 5 minutes
```

In Kubernetes, where pods come and go and their addresses are reused, a pod is profiled as part of its **workload** instead (`shop/Deployment/checkout`): every replica adds a sample a minute to one baseline, so a new pod is judged from its first minute, and scaling from 3 replicas to 10 is not itself anomalous. A CronJob's Jobs share the CronJob's baseline; bare pods and one-off Jobs, their namespace's. Alerts say which baseline they were judged against (`baseline` in the details). This needs pods named ([Kubernetes](../running/kubernetes.md)); other addresses, such as the nodes', keep a baseline each. Workload baselines are saved with the others, so they survive restarts.

# Suppressions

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

Suppressions are reloaded together with the rules: see [Reloading](rules.md#reloading).

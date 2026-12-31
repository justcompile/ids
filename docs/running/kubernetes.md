# Kubernetes

```sh
make image                                     # localhost/ids:dev, from target/linux/ids
kind load docker-image localhost/ids:dev       # or push it to your registry
helm install ids deploy/helm/ids --namespace ids --create-namespace
kubectl -n ids port-forward svc/ids-collector 8080   # the dashboard
```

The chart in `deploy/helm/ids` runs ids alongside any CNI. It runs a collector (a Deployment with the dashboard, reachable only in the cluster), and an agent DaemonSet on every node. Each agent pod has two containers with the systemd units' privileges:

| Container | Does | Can |
|---|---|---|
| `host` | programs started in any pod or on the node (eBPF), the node's files and logins; names this node's pods and the Services from the API | `DAC_READ_SEARCH`, `SYS_PTRACE`, `BPF`, `PERFMON`; the node's file system read-only at `/host` (`[agent] root`); `get`, `list` and `watch` on pods |
| `network` | captures the node's pod interfaces, and names the process and container behind each connection | `NET_RAW`, `BPF`, `PERFMON`; neither the node's files nor any credentials |

Both use the node's process and network namespaces, so the namespace must allow privileged pods (`pod-security.kubernetes.io/enforce: privileged`). Set `agent.network.interfaces` for the CNI: `veth*` (kindnet, the default), `cali*` (Calico), `lxc*` (Cilium) or `cni0` (Flannel). `make image kind-test` checks the whole thing on a two-node kind cluster (`CNI=calico` for one with Calico), and CI runs both.

Network alerts name the pod or Service behind each address at the time (`src_k8s`, `dst_k8s`): `NET-1004 … 10.244.0.6:59050 (pod default/ids-probe) -> 10.96.108.31:8080 (service ids/ids-collector)`. Each agent names its node's pods and every Service. The collector watches every pod in the cluster (`collector.podNames`) and names, in the alerts sent to it, the pods on other nodes. An alert that may name a pod whose address the API has not given yet, one that has only just started, is held back for up to 5 s for it. Alerts about a process in a pod name it: `HOST-2003 … by probe[4242] (exe /tmp/probe) as root in pod shop/checkout-7d9c5-x2f4q (container app)`, with its workload (`Deployment/checkout`) in the JSON. Only the `host` container has an API token (`agent.podNames`, on by default): the `network` container asks it for names over a Unix socket in a volume the two share (`[kubernetes] socket`). What comes next is in [the Kubernetes design](../design/kubernetes.md).

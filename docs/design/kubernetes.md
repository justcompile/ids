# Design: ids on Kubernetes

Status: proposal, for discussion. Nothing here is built yet.

## Summary

ids runs **alongside** whatever CNI a cluster uses: an agent per node as a
DaemonSet, and the collector as a Deployment. Most of what it needs exists
already:

- packet capture on interface patterns (#42);
- the process and container behind each connection (#41);
- every program started, in any container (#40).

What Kubernetes adds is **identity**. Alerts and records must name the
pod, namespace, workload and node, because in a cluster an IP address
means little for long.

Being *part of* a CNI does not fit: a CNI plugin never sees traffic (see
below). There are two better ways to integrate:

- **read the CNI's own flow data:** Cilium's Hubble, where packet capture
  falls short;
- **respond through the CNI:** quarantine a pod with a NetworkPolicy, as an
  opt-in.

Related: [telemetry and retrohunting](telemetry-and-retrohunting.md), whose
"one agent per server" option becomes "one agent per node" here.

## Why not a CNI plugin

A CNI plugin is a short-lived executable. The container runtime runs it
when a pod is created or deleted (`ADD`, `DEL`, `CHECK`). It sets up the
pod's interfaces and addresses, then exits. The parts of Calico or Cilium
that run all the time are separate node agents, which program iptables or
eBPF.

An ids plugin, chained after the real one, would learn "pod X has
interface Y and address Z" at creation time and nothing else. The
Kubernetes API gives the same information more simply, and for pods that
existed before ids was installed.

## Deployment

```
 every node: DaemonSet ids-agent
   ├─ host module: programs started (eBPF), node FIM, node logins
   ├─ network module: pod and node interfaces      ──▶ alerts, telemetry
   ├─ connection monitor (eBPF)                         │
   └─ pod metadata: watches this node's pods            │
                                                        ▼
 Deployment ids-collector (+ Service, PVC for the telemetry store)
```

The agent pod needs:

- **Host namespaces:**
  - `hostNetwork`, to capture on the node's interfaces;
  - `hostPID`, so `/proc` holds the node's processes. The process monitor
    reads parents and executables there.
- **Capabilities:**
  - network module: `NET_RAW`, `BPF`, `PERFMON`;
  - host module: `DAC_READ_SEARCH` and `SYS_PTRACE`.

  This is the split the systemd units make today. With the two-process
  agent from the telemetry doc, the network child keeps only the first
  three.
- **Mounts:**
  - `/sys/fs/cgroup` and `/sys/kernel/btf` (read-only);
  - the node's root at `/host` (read-only), for file integrity;
  - the journal (`/var/log/journal`, `/run/log/journal`, `/etc/machine-id`),
    for node logins.
- **Path prefix:** FIM and log paths take a prefix (`/host`), so that
  `/etc/shadow` in the config means the node's file, not the container's.
- **Namespace:** pod security admission must allow privileged pods in the
  namespace ids runs in (`pod-security.kubernetes.io/enforce: privileged`).
- **RBAC:** `get`, `list` and `watch` on pods and namespaces, and
  ReplicaSets to name Deployments. Pods are watched for this node only
  (`spec.nodeName`).

The packaging is:

- a container image (distroless or Debian slim, with `journalctl` for node
  logins);
- a Helm chart, with per-CNI defaults (below), the collector, and the
  agent's config as a ConfigMap.

## Seeing pod traffic

The agent captures on pod interfaces, not only `eth0`. #42 already matches
interface patterns, picks up new pods' interfaces within 10 s, and drops
copies of a packet seen on two interfaces.

| CNI | Pod interfaces | Overlay between nodes | Notes |
|---|---|---|---|
| Flannel (k3s default) | `cni0` bridge, `veth*` | `flannel.1` (VXLAN) | capture `cni0`: one bridge sees the node's pods |
| Calico | `cali*`, one per pod, routed, no bridge | `vxlan.calico` or `tunl0` (IP-in-IP), or none (BGP) | capture `cali*` |
| Cilium | `lxc*` | `cilium_vxlan` or `cilium_geneve`, or none | the eBPF datapath may pass packets between pods on one node without the host-side interface: **to be tested** |
| kindnet (kind) | `veth*` | none | for testing |

**Traffic between nodes.** With an overlay, traffic between pods on two
nodes crosses `eth0` wrapped in VXLAN or Geneve. Capturing on each node's
pod interfaces already sees it unwrapped. Decoding VXLAN (UDP 4789) and
Geneve (UDP 6081) as well is small, and would let a single capture on
`eth0` see it too.

**Copies.** A pod's packet is seen on its own interface and again on a
bridge, or on the overlay device. Copies with the same addresses are
dropped (#42). Copies whose addresses change through NAT, such as Service
IPs and egress SNAT, are analysed twice. Pod-interface captures see the
real pod addresses, so the per-CNI defaults capture pod interfaces and
filter `eth0` to traffic leaving or entering the cluster.

## Kubernetes identity

### For a process

The eBPF monitors already report a cgroup's name and its parent's (#42),
and the pod's UID is in the cgroup path:

- systemd driver:
  `/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod<uid>.slice/cri-containerd-<id>.scope`
- cgroupfs driver: `/kubepods/burstable/pod<uid>/<id>`

So the container ID and the pod UID are known for every process start and
connection with no lookup at all. A watch on this node's pods maps the UID
to the pod's details. It also records each container ID's name, so the
container is named as well (`app`, `istio-proxy`).

### For an address

Network alerts and flow records carry addresses. Most are pod IPs, which
are reused as pods come and go. The same watch keeps `pod IP → pod` for
this node's pods, with start and end times, so an alert is matched to the
pod that had the address *at the time*. Addresses of pods on other nodes
are named by the collector, which can watch all pods. A Service's cluster
IP is named as the Service.

### In alerts and records

A `k8s` object goes on each endpoint and on the process:

```json
"process": { "pid": 4242, "name": "curl", "container": "3f2a1b2c3d4e",
             "k8s": { "namespace": "shop", "pod": "checkout-7d9c-x2f4q",
                      "container": "app", "workload": "Deployment/checkout",
                      "node": "worker-3" } },
"src_k8s": { "namespace": "shop", "pod": "checkout-7d9c-x2f4q", "workload": "Deployment/checkout" },
"dst_k8s": { "service": "payments/payments-api" }
```

**Labels.** Rules and suppressions can match the new fields. For
example, `src_k8s.namespace: kube-system` lets known system traffic be
suppressed by namespace rather than by IP, which would churn. Anomaly
baselines could also be kept per workload rather than per IP, because
pods of one Deployment behave alike and live briefly: a baseline per pod
IP never matures.

This identity work helps plain Docker and podman hosts too: container
names come from the same idea, with the runtime's API in place of the
Kubernetes one.

## What is different in a cluster

- **Encryption.** With a service mesh (Istio, Linkerd: mTLS between
  sidecars) or node encryption (Cilium or Calico with WireGuard), traffic
  is encrypted by the time it reaches the node. Payload rules then see
  little. What still works:
  - eBPF process and connection visibility, which is independent of
    encryption;
  - TLS metadata;
  - flows, beacons, scans and anomalies.

  In a cluster, host and eBPF signals carry more of the weight.
- **Volume.** Traffic between pods inside the cluster dwarfs traffic in
  and out. The summaries and caps in the telemetry design apply here
  first.
- **Churn.** Pods, IPs and interfaces come and go by the minute. This is
  why identity is tied to the pod and the time, and why baselines are kept
  per workload.
- **Node-level FIM.** File integrity watches the node through `/host`. Files
  inside containers' own file systems (the overlay layers) are another
  matter, and are left out of this design.

## Integrating with a CNI

1. **Read Hubble's flows (Cilium).** Hubble exports every flow with source
   and destination pod identity, verdict and L7 metadata, over gRPC from
   each node or from Hubble Relay. An ids input that reads them would feed:
   - the flow detectors (beacons, scans, anomalies, threat intel);
   - the telemetry store.

   It needs no packet capture, and works with Cilium's datapath rather
   than against it. It depends on the telemetry design's flow records,
   because the detectors must accept records as well as packets (phase 4
   there).
2. **Respond through the CNI** (deferred; see the phases). An opt-in action on chosen rules labels a
   pod `ids.quarantine=true`. A NetworkPolicy installed by the chart then
   cuts the pod off, and the CNI enforces it. This needs `patch` on pods.
   It is off by default, limited to named rules and namespaces, and
   recorded as an alert of its own: a false positive here is an outage.
3. **Calico flow logs** (Calico Enterprise) could be read the same way as
   Hubble, if there is demand.

## Phases

1. **Identity from cgroups.** Pod UID, container ID and container name from
   the cgroup path, with the watch on this node's pods, on process starts
   and connections. Done when a process or connection alert from a kind or
   k3s cluster names the pod, namespace and workload.
2. **Image, DaemonSet, chart, on kind.** Kind runs on a developer's
   machine and in CI, so it is the first target. Done when `helm install`
   on kind (kindnet), and then on kind with Calico, produces alerts from pod
   traffic, with pod identity on both ends, and CI runs that test. This
   shares work with the packaging item in TODO.md.
3. **Addresses to pods, Services and suppressions.** The `src_k8s` and
   `dst_k8s` fields, matched by time; rules and suppressions on them;
   collector-side naming of pods on other nodes.
4. **Cilium**, on kind as well. Test whether capture on `lxc*` misses
   traffic between pods on one node. If it does, add the Hubble input.
5. **Managed clusters:** EKS, GKE, AKS, with their default CNIs (the AWS
   VPC CNI, GKE Dataplane V2 (Cilium), Azure CNI). Their node images,
   kernels and pod security defaults differ from kind's.

**Quarantine through NetworkPolicy** is deferred: it will be decided once
ids works on a cluster.

Phase 1 comes first because it benefits every host that runs containers,
not only clusters. Phases 1 and 2 are a few pull requests each.

## Open questions

Decided: kind first (it runs locally and in CI), managed clusters second.
Quarantine is deferred until ids works on a cluster.

1. **One agent or two DaemonSets?** One agent per node follows the
   telemetry doc's option. Two DaemonSets (host and network) would let
   clusters choose one.
2. **Per-workload baselines:** in phase 3, or later with the anomaly
   model work in TODO.md?

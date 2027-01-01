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
 every node: DaemonSet ids-agent, one pod with two containers
   ├─ host:    programs started (eBPF), node FIM, node logins,
   │           watches this node's pods, answers identity lookups ─┐
   │                    ▲ (Unix socket in a shared emptyDir)       │
   └─ network: pod and node interfaces, connection monitor (eBPF) ─┤
                                                                   ▼ alerts,
 Deployment ids-collector (+ Service, PVC for the telemetry store)   telemetry
```

### One DaemonSet, two containers

ids runs as **one DaemonSet whose pod has two containers**, `host` and
`network`. Each container in a pod has its own security context, resource
limits and restarts. So this gives:

- **One install:** one pod and one identity per node (the node's name).
- **Separate privileges:** the network container, which parses hostile
  input, keeps only what capture needs.
- **Separate limits:** the network container's CPU and memory grow with
  traffic. If it is killed, host monitoring carries on.
- **Supervision for free:** the kubelet restarts each container. This is
  the "one unit, two processes" design from the telemetry doc, with the
  kubelet as the supervisor.

**Who watches the API.** Only the `host` container watches this node's pods,
and only it holds the API token. The pod sets
`automountServiceAccountToken: false` and mounts a projected token into
`host` alone. The `network` container asks `host` for identities (by
cgroup, pod UID or IP) over a Unix socket in a shared `emptyDir`. If the
socket is down, it still reports what the cgroup path gives (pod UID and
container ID).

The design costs one API watch per node, and nothing that parses packets
can read cluster credentials.

**Options.** Chart values turn either container off, for example for
host-only monitoring where a mesh encrypts everything. If a cluster needs
the two on different nodes, such as capture only on ingress nodes, the
chart can split them into two DaemonSets later. Until then, one is
simpler.

Alternatives considered:

- **One container:** it would hold the union of both containers'
  privileges, so the packet parsers would run with host rights, and one
  memory limit would cover both.
- **Two DaemonSets from the start:** two pods and two API watches per
  node, and more for users to set up, for a choice few clusters need.

### What the pod needs

- **Host namespaces:**
  - `hostNetwork`, to capture on the node's interfaces;
  - `hostPID`, so `/proc` holds the node's processes. The process monitor
    reads parents and executables there.
- **Capabilities, per container:**
  - `network`: `NET_RAW`, `BPF`, `PERFMON`;
  - `host`: `DAC_READ_SEARCH`, `SYS_PTRACE`, `BPF`, `PERFMON`.

  This is the split the systemd units make today.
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
  ReplicaSets to name Deployments, used by the `host` container only. Pods
  are watched for this node only (`spec.nodeName`).

The packaging is:

- a container image (distroless or Debian slim, with `journalctl` for node
  logins);
- a Helm chart, with per-CNI defaults (below), the collector, and the
  agent's config as a ConfigMap.

## Seeing pod traffic

The agent captures on pod interfaces, not only `eth0`. #42 already matches
interface patterns, picks up new pods' interfaces as they appear, and drops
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
"dst_k8s": { "namespace": "payments", "service": "payments-api" }
```

An address is named by the pod or Service that had it at the alert's time.
The pod watch keeps each pod's addresses from its `startTime` until it
finishes or is deleted, and a Service watch does the same for cluster IPs.
A pod on the node's network is not named by address, since its address is
the node's. The address a connection was made from is known before the
API has it: a pod that connects the moment it starts would otherwise go
unnamed. So the end of a network alert that the process's connection was
made from is named after that process's pod.

**Labels.** Rules and suppressions can match the new fields. For
example, `src_k8s.namespace: kube-system` lets known system traffic be
suppressed by namespace rather than by IP, which would churn.

This identity work helps plain Docker and podman hosts too: container
names come from the same idea, with the runtime's API in place of the
Kubernetes one.

### Baselines per workload

The anomaly detector keeps a baseline **per monitored IP address**. Every
minute (`bucket_secs`) it measures five things per host:

- bytes out;
- packets out;
- flows out;
- distinct destinations;
- distinct ports.

For each, it keeps a moving mean and variance (`alpha`). It alerts on a
minute more than `z_threshold` standard deviations from the mean, after 15
minutes of learning (`warmup_buckets`).

That suits servers, whose addresses last for months. In a cluster it fails
both ways:

- **Pods are short-lived.** A new pod's IP has no baseline, so it is still
  learning when something happens.
- **IPs get reused.** An unrelated pod that gets a reused IP inherits a
  baseline learned from different behaviour.

Instead, a pod's metrics go into the baseline of its **workload**
(`namespace/Kind/name`, for example `shop/Deployment/checkout`):

- **Shared learning:** every replica adds samples to one baseline.
  Samples are taken per pod rather than summed, so that scaling from 3
  replicas to 10 does not itself look anomalous.
- **New pods:** a new pod is judged against its workload from its first
  minute, with no warm-up of its own.
- **First-seen destinations:** "checkout has never talked to this
  destination" holds across all its replicas. This is the first-seen
  destinations idea in TODO.md's anomaly item, and a strong signal of a
  compromised pod.
- **Fallback:** a Job started by a CronJob uses the CronJob's name, since
  the Job's own name changes each run. Bare pods and one-off Jobs use a
  baseline per namespace.

The complications:

- **Unequal replicas:** leader and followers, shards or a canary differ
  for real. Their spread widens the baseline, which lowers sensitivity
  rather than causing false alerts.
- **New versions:** a new version can change behaviour legitimately. A
  rollout, seen as a new ReplicaSet or image, makes the baseline adapt
  faster for a while (a larger `alpha`). It is not reset, because a
  compromise can arrive with a deployment.
- **Persistence:** baselines are saved by workload, which also makes them
  survive pod restarts.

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

   Done so far: process starts and connections carry their cgroup, unit,
   container and pod UID (the exec eBPF program now sends the cgroup id),
   and host alerts about a process have the same `process` object as
   network alerts. Host rules can match on `container` and `pod_uid`. The
   `host` container watches its node's pods (`[kubernetes]`, a list then a
   watch, with `get`, `list` and `watch` on pods only), and host alerts carry
   `process.k8s`. The `network` container asks it over a Unix socket in a
   shared `emptyDir` (`[kubernetes] socket`), so network alerts carry them
   too. **Phase 1 is done.**
2. **Image, DaemonSet, chart, on kind.** Kind runs on a developer's
   machine and in CI, so it is the first target. Done when `helm install`
   on kind (kindnet), and then on kind with Calico, produces alerts from pod
   traffic, with pod identity on both ends, and CI runs that test. This
   shares work with the packaging item in TODO.md.

   Done so far: the image (`make image`), the chart (`deploy/helm/ids`), and
   `make kind-test` on kindnet, in CI. A pod's request raises a network
   alert naming its process and container, and its program in `/tmp` a host
   alert. Getting there needed:
   - **Interfaces as they appear.** The sensor rescans when the kernel
     reports a new interface (netlink), not every 10 s: a pod that acts
     at once was otherwise missed on its own interface.
   - **Connections to Services.** Seen after DNAT, going to a pod, a
     connection is matched by its local address and port. The older guess
     for SNAT had named the API server, which also talked to that pod. The
     local port is known once the connection is made, which can be after
     the first request is seen: the match waits (at most 200 ms) until
     every connection event from before the alert has been read.
   - **The node's cgroups.** The eBPF programs send cgroup names cut to 63
     bytes, too short for `cri-containerd-<id>.scope`. The chart mounts the
     node's `/sys/fs/cgroup`, which gives the full path, pod UID included.
     A cut-off name still gives the short container ID.

   - **Calico.** `CNI=calico make kind-test` makes a cluster without
     kindnet, installs Calico from its release manifest (pinned by version
     and digest) and captures `cali*`. The same alerts, named the same way,
     came with no change to ids: pods' interfaces are routed rather than
     bridged, but each is still one interface per pod on the node. CI runs
     both CNIs. **Phase 2 is done.**
3. **Addresses to pods, Services, suppressions and baselines.**
   - The `src_k8s` and `dst_k8s` fields, matched by time: done for pods
     on the agent's node and Services (the `host` container also watches
     Services; the `network` container asks it).
   - Collector-side naming of pods on other nodes: done. The collector
     watches every pod, with addresses indexed, and names what alerts sent
     to it leave unnamed. A pod's address reaches the API only after its
     first programs can use it, so an alert that may be about a pod just
     started is held back up to 5 s for it. The kind test has two nodes,
     with the probe and the collector on different ones.
   - Suppressions on them: done. `[[detect.suppress]]` takes `src_k8s`,
     `dst_k8s`, `process_k8s` and `k8s` (any of them), by namespace, pod,
     workload, Service and container. These are checked once alerts are
     named, and a collector applies its own to what is sent to it, after
     naming pods on other nodes. The chart takes them as `suppress` in its
     values.
   - Rules on them: host and network rules are matched before alerts are
     named, so this needs names at detection time; left for later.
   - Anomaly baselines per workload: done. Where pods are named, a pod's
     samples go to its workload's baseline, one per pod, with the CronJob
     and namespace fallbacks above. A bucket's samples together move the
     baseline as one would, and count as one bucket of warm-up. Addresses
     are named once a bucket, when it closes, out of the packet path; a
     pod's address loses its baseline per address. An idle pod is sampled
     as idle while it lasts, for up to 10 buckets. Baselines by workload
     are saved with the others.
   - First-seen destinations by workload: done. A workload's destinations
     are named to last: another workload, a Service, or outside the cluster
     the DNS name the pod looked up, else the address; each with its port.
     After `new_destinations_learn_secs` (a day) of learning, a new one
     raises `ANOM-NEW-DST`: one alert a bucket per workload, medium outside
     the cluster and low inside. A workload with more than 512 is left out.
     Learned destinations are saved with the baselines.
   - Left for later: adapting faster after a rollout (which needs the
     ReplicaSet or image in the pod's names).

   Done when a pod replaced by a new replica is judged against its
   workload's baseline from its first minute.
4. **Cilium**, on kind as well. Test whether capture on `lxc*` misses
   traffic between pods on one node. If it does, add the Hubble input.
5. **Managed clusters:** EKS, GKE, AKS, with their default CNIs (the AWS
   VPC CNI, GKE Dataplane V2 (Cilium), Azure CNI). Their node images,
   kernels and pod security defaults differ from kind's.

**Quarantine through NetworkPolicy** is deferred: it will be decided once
ids works on a cluster.

Phase 1 comes first because it benefits every host that runs containers,
not only clusters. Phases 1 and 2 are a few pull requests each.

## Decisions and open questions

Decided:

- kind first (it runs locally and in CI), managed clusters second;
- quarantine deferred until ids works on a cluster.

No questions are left open for now. The one DaemonSet with two containers,
and baselines per workload in phase 3, are proposed above.

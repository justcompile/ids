#!/usr/bin/env bash
# Deploys ids to a kind cluster with the Helm chart and checks what it reports
# from a pod's activity:
#   - a network alert (a scanner's user agent), naming the process, the
#     container and the pod that made the connection;
#   - a host alert (a program run from /tmp), naming its container and pod.
# Both must name the pod as the Kubernetes API does (default/ids-probe): the
# host container from the API, the network container by asking it. The
# network alert must also name its addresses: the probe pod, and the
# collector's Service or pod. The cluster has two nodes, and the collector
# runs on the other one: the alert its node's sensor raises, about a pod it
# cannot know, must be named by the collector. A second probe runs first in a
# namespace suppressed by name: none of its alerts may reach the collector,
# which must itself drop the one from the other node. Last, a sensor must
# profile pods by workload.
#
# Usage: make image kind-test, or deploy/kind/test.sh. Environment:
#   IMAGE      the image to load (default localhost/ids:dev)
#   CONTAINER  podman or docker (default: whichever is installed)
#   CNI        kindnet (kind's own, the default) or calico
#   CLUSTER    the kind cluster's name (default ids-test, or ids-test-calico);
#              created if missing
#   KEEP=1     keep the cluster afterwards (it is deleted only if this made it)
set -euo pipefail

IMAGE=${IMAGE:-localhost/ids:dev}
CONTAINER=${CONTAINER:-$(command -v podman || command -v docker)}
CNI=${CNI:-kindnet}
# Calico's manifest, pinned to the release and its digest.
CALICO_VERSION=v3.33.1
CALICO_SHA256=3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495
case $CNI in
    kindnet) CLUSTER=${CLUSTER:-ids-test} interfaces='veth*' ;;
    calico) CLUSTER=${CLUSTER:-ids-test-calico} interfaces='cali*' ;;
    *) echo "CNI must be kindnet or calico, not $CNI" >&2; exit 2 ;;
esac
NS=ids
RELEASE=ids
QUIET=ids-quiet
here=$(cd "$(dirname "$0")" && pwd)
chart=$here/../helm/ids
ctx=kind-$CLUSTER

case $(basename "$CONTAINER") in
    podman) export KIND_EXPERIMENTAL_PROVIDER=podman ;;
esac

log() { printf '\n== %s\n' "$*"; }
k() { kubectl --context "$ctx" "$@"; }

created=
work=$(mktemp -d)
# shellcheck disable=SC2329 # run by the trap
finish() {
    status=$?
    if [ "$status" -ne 0 ]; then
        log "failed; the agent's logs:"
        k -n "$NS" logs -l app.kubernetes.io/component=agent --all-containers --prefix --tail=60 || true
        k -n "$NS" get pods -o wide || true
    fi
    rm -f "$work/image.tar" "$work/result" "$work/calico.yaml" "$work/values.yaml"
    rmdir "$work"
    if [ -n "$created" ] && [ -z "${KEEP:-}" ]; then
        log "deleting kind cluster $CLUSTER"
        kind delete cluster --name "$CLUSTER"
    fi
    exit "$status"
}
trap finish EXIT

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
    log "creating kind cluster $CLUSTER ($CNI)"
    created=1
    if [ "$CNI" = calico ]; then
        # Not ready until it has a CNI.
        kind create cluster --name "$CLUSTER" --config "$here/calico.yaml"
        log "installing Calico $CALICO_VERSION"
        curl -fsSL -o "$work/calico.yaml" \
            "https://raw.githubusercontent.com/projectcalico/calico/$CALICO_VERSION/manifests/calico.yaml"
        got=$(sha256 "$work/calico.yaml")
        if [ "$got" != "$CALICO_SHA256" ]; then
            echo "calico.yaml: sha256 $got, not $CALICO_SHA256" >&2
            exit 1
        fi
        k apply -f "$work/calico.yaml" >/dev/null
        k -n kube-system rollout status daemonset/calico-node --timeout 5m
        k wait --for=condition=Ready nodes --all --timeout 3m
    else
        kind create cluster --name "$CLUSTER" --config "$here/kindnet.yaml" --wait 180s
    fi
fi

log "loading $IMAGE"
"$CONTAINER" save -o "$work/image.tar" "$IMAGE"
kind load image-archive "$work/image.tar" --name "$CLUSTER"

log "installing the chart"
repo=${IMAGE%:*} tag=${IMAGE##*:}
# A namespace whose alerts are suppressed, by its name.
cat >"$work/values.yaml" <<EOF
suppress:
  - k8s: { namespace: [$QUIET] }
    reason: the kind test's quiet probe
EOF
helm --kube-context "$ctx" upgrade --install "$RELEASE" "$chart" --namespace "$NS" --create-namespace \
    --set image.repository="$repo" --set image.tag="$tag" --set image.pullPolicy=Never \
    --set "agent.network.interfaces={$interfaces}" -f "$work/values.yaml" --wait --timeout 3m
if [ -z "$created" ]; then
    # The same tag as before, for a new image: start again with it.
    k -n "$NS" rollout restart daemonset/"$RELEASE"-agent deployment/"$RELEASE"-collector
fi
k -n "$NS" rollout status daemonset/"$RELEASE"-agent --timeout 2m
k -n "$NS" rollout status deployment/"$RELEASE"-collector --timeout 2m

api() { k get --raw "/api/v1/namespaces/$NS/services/$RELEASE-collector:8080/proxy$1"; }

# Python for JSON; -I so nothing in the current directory is imported.
py() { python3 -I -c "$@"; }

log "waiting for each node's agent and sensor to report"
# The probe runs on the control plane; the collector, which the control
# plane's taint keeps off it, on the worker.
node=$(k get nodes -l node-role.kubernetes.io/control-plane -o jsonpath='{.items[0].metadata.name}')
collector_node=$(k -n "$NS" get pod -l app.kubernetes.io/component=collector \
    -o jsonpath='{.items[0].spec.nodeName}')
want=$(k get nodes -o jsonpath='{range .items[*]}{.metadata.name} agent {.metadata.name} sensor {end}' |
    py 'import sys; w = sys.stdin.read().split(); print(" ".join(sorted("%s/%s" % p for p in zip(w[::2], w[1::2]))))')
for _ in $(seq 60); do
    roles=$(api /api/stats | py 'import json,sys; print(" ".join(sorted("%s/%s" % (s["name"], s["role"]) for s in json.load(sys.stdin)["sensors"])))' || true)
    [ "$roles" = "$want" ] && break
    sleep 2
done
echo "reporting: ${roles:-nothing}"
echo "probe on $node, collector on $collector_node"
[ "$roles" = "$want" ]
[ "$node" != "$collector_node" ]

# At once: the sensor must open the pod's interface as it appears. The ids
# image has bash, whose /dev/tcp makes the request: nothing to pull.
probe() {
    k -n "$1" delete pod ids-probe --ignore-not-found --wait >/dev/null
    k -n "$1" run ids-probe --image="$IMAGE" --image-pull-policy=Never --restart=Never \
        --overrides='{"apiVersion": "v1", "spec": {"nodeName": "'"$node"'"}}' \
        --command -- bash -c '
            exec 3<>"/dev/tcp/'"$RELEASE-collector.$NS"'.svc/8080"
            printf "GET / HTTP/1.1\r\nHost: ids\r\nUser-Agent: nikto/2.5\r\nConnection: close\r\n\r\n" >&3
            cat <&3 >/dev/null
            cp /usr/bin/sleep /tmp/probe && /tmp/probe 1'
    k -n "$1" wait pod/ids-probe --for=jsonpath='{.status.phase}'=Succeeded --timeout 2m
}

log "running a pod that misbehaves in a suppressed namespace"
k create namespace "$QUIET" --dry-run=client -o yaml | k apply -f - >/dev/null
probe "$QUIET"

log "running a pod that misbehaves"
probe default
container=$(k -n default get pod ids-probe -o jsonpath='{.status.containerStatuses[0].containerID}')
container=${container#*://}
container=${container:0:12}
pod=$(k -n default get pod ids-probe -o jsonpath='{.metadata.uid}')
echo "probe container: $container, pod: $pod"

log "checking the collector's alerts"
check='
import json, sys
want, pod, node, ns, collector, collector_node, quiet = sys.argv[1:8]
alerts = json.load(sys.stdin)["alerts"]
def show(a):
    p = a.get("process") or {}
    k = p.get("k8s") or {}
    return "%s %s (sensor %s, process %s, container %s, pod %s, k8s %s/%s container %s, src %s, dst %s)" % (
        a["rule_id"], a["title"], a["sensor"], p.get("name"), p.get("container"), p.get("pod_uid"),
        k.get("namespace"), k.get("pod"), k.get("container"), a.get("src_k8s"), a.get("dst_k8s"))
for a in alerts:
    print("  " + show(a))
def placed(a):
    p = a.get("process") or {}
    return p.get("container") == want and p.get("pod_uid") == pod and a["sensor"] == node
net = [a for a in alerts if a["rule_id"] == "NET-1004" and placed(a)]
host = [a for a in alerts if a["rule_id"] == "HOST-2003" and placed(a) and "/tmp/probe" in json.dumps(a)]
def named(a):
    k = a["process"].get("k8s") or {}
    return k.get("namespace") == "default" and k.get("pod") == "ids-probe" and k.get("node") == node
host_named = [a for a in host if named(a)]
# The addresses: the probe pod, and the collector (its Service, or its pod
# where seen after the Service address was translated).
def addressed(a):
    s, d = a.get("src_k8s") or {}, a.get("dst_k8s") or {}
    to_collector = d.get("namespace") == ns and (
        d.get("service") == collector or (d.get("workload") or "") == "Deployment/" + collector)
    return s.get("namespace") == "default" and s.get("pod") == "ids-probe" and to_collector
net_named = [a for a in net if named(a) and addressed(a)]
# Seen arriving at the collector, on its node: the probe, on another node,
# is named by the collector, which watches every pod.
remote = [a for a in alerts if a["rule_id"] == "NET-1004" and a["sensor"] == collector_node
          and (a.get("src_k8s") or {}).get("pod") == "ids-probe"
          and (a.get("src_k8s") or {}).get("node") == node]
print("naming the probe container and pod: network alert", bool(net), "| host alert", bool(host),
      "| naming default/ids-probe: network alert", bool(net_named), "| host alert", bool(host_named),
      "| from the other node", bool(remote))
# Nothing from the suppressed namespace, by any of its names.
def names(a):
    p = (a.get("process") or {}).get("k8s") or {}
    return [k.get("namespace") for k in (p, a.get("src_k8s") or {}, a.get("dst_k8s") or {})]
loud = [a for a in alerts if quiet in names(a)]
print("alerts from the suppressed namespace:", len(loud))
ok = bool(net_named) and bool(host_named) and bool(remote) and not loud
sys.exit(0 if ok else 1)
'
for _ in $(seq 30); do
    if api "/api/alerts?limit=100" | py "$check" "$container" "$pod" "$node" "$NS" "$RELEASE-collector" "$collector_node" "$QUIET" >"$work/result"; then
        cat "$work/result"
        # The collector's node could not name the quiet probe, on the other
        # node: the collector did, and dropped its alert.
        suppressed=$(api /api/stats | py 'import json,sys; print(json.load(sys.stdin)["suppressed"])')
        echo "suppressed by the collector: $suppressed"
        [ "$suppressed" -ge 1 ]
        # Pods' traffic is profiled by workload, once a minute: by a network
        # container, which names the pods by asking the host container.
        log "waiting for a baseline by workload"
        for _ in $(seq 90); do
            workloads=$(api /api/stats | py 'import json,sys; print(max([(s.get("stats") or {}).get("anomaly_workloads", 0) for s in json.load(sys.stdin)["sensors"]] + [0]))')
            if [ "$workloads" -ge 1 ]; then
                echo "workloads with a baseline: $workloads"
                log "ok"
                exit 0
            fi
            sleep 2
        done
        echo "no sensor has a baseline by workload"
        exit 1
    fi
    sleep 2
done
cat "$work/result"
exit 1

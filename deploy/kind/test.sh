#!/usr/bin/env bash
# Deploys ids to a kind cluster with the Helm chart and checks what it reports
# from a pod's activity:
#   - a network alert (a scanner's user agent), naming the process, the
#     container and the pod that made the connection;
#   - a host alert (a program run from /tmp), naming its container and pod.
# Both must name the pod as the Kubernetes API does (default/ids-probe): the
# host container from the API, the network container by asking it.
#
# Usage: make image kind-test, or deploy/kind/test.sh. Environment:
#   IMAGE      the image to load (default localhost/ids:dev)
#   CONTAINER  podman or docker (default: whichever is installed)
#   CLUSTER    the kind cluster's name (default ids-test); created if missing
#   KEEP=1     keep the cluster afterwards (it is deleted only if this made it)
set -euo pipefail

IMAGE=${IMAGE:-localhost/ids:dev}
CONTAINER=${CONTAINER:-$(command -v podman || command -v docker)}
CLUSTER=${CLUSTER:-ids-test}
NS=ids
RELEASE=ids
here=$(cd "$(dirname "$0")" && pwd)
chart=$here/../helm/ids
ctx=kind-$CLUSTER

case $(basename "$CONTAINER") in
    podman) export KIND_EXPERIMENTAL_PROVIDER=podman ;;
esac

log() { printf '\n== %s\n' "$*"; }
k() { kubectl --context "$ctx" "$@"; }

created=
if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
    log "creating kind cluster $CLUSTER"
    kind create cluster --name "$CLUSTER" --wait 180s
    created=1
fi

work=$(mktemp -d)
# shellcheck disable=SC2329 # run by the trap
finish() {
    status=$?
    if [ "$status" -ne 0 ]; then
        log "failed; the agent's logs:"
        k -n "$NS" logs -l app.kubernetes.io/component=agent --all-containers --prefix --tail=60 || true
        k -n "$NS" get pods -o wide || true
    fi
    rm -f "$work/image.tar" "$work/result"
    rmdir "$work"
    if [ -n "$created" ] && [ -z "${KEEP:-}" ]; then
        log "deleting kind cluster $CLUSTER"
        kind delete cluster --name "$CLUSTER"
    fi
    exit "$status"
}
trap finish EXIT

log "loading $IMAGE"
"$CONTAINER" save -o "$work/image.tar" "$IMAGE"
kind load image-archive "$work/image.tar" --name "$CLUSTER"

log "installing the chart"
repo=${IMAGE%:*} tag=${IMAGE##*:}
helm --kube-context "$ctx" upgrade --install "$RELEASE" "$chart" --namespace "$NS" --create-namespace \
    --set image.repository="$repo" --set image.tag="$tag" --set image.pullPolicy=Never --wait --timeout 3m
if [ -z "$created" ]; then
    # The same tag as before, for a new image: start again with it.
    k -n "$NS" rollout restart daemonset/"$RELEASE"-agent deployment/"$RELEASE"-collector
fi
k -n "$NS" rollout status daemonset/"$RELEASE"-agent --timeout 2m
k -n "$NS" rollout status deployment/"$RELEASE"-collector --timeout 2m

api() { k get --raw "/api/v1/namespaces/$NS/services/$RELEASE-collector:8080/proxy$1"; }

# Python for JSON; -I so nothing in the current directory is imported.
py() { python3 -I -c "$@"; }

log "waiting for the node's agent and sensor to report"
node=$(k get nodes -o jsonpath='{.items[0].metadata.name}')
for _ in $(seq 60); do
    roles=$(api /api/stats | py 'import json,sys; print(" ".join(sorted(s["role"] for s in json.load(sys.stdin)["sensors"])))' || true)
    [ "$roles" = "agent sensor" ] && break
    sleep 2
done
echo "reporting from $node: ${roles:-nothing}"
[ "$roles" = "agent sensor" ]

log "running a pod that misbehaves"
# At once: the sensor must open the pod's interface as it appears. The ids
# image has bash, whose /dev/tcp makes the request: nothing to pull.
k -n default delete pod ids-probe --ignore-not-found --wait >/dev/null
k -n default run ids-probe --image="$IMAGE" --image-pull-policy=Never --restart=Never \
    --command -- bash -c '
        exec 3<>"/dev/tcp/'"$RELEASE-collector.$NS"'.svc/8080"
        printf "GET / HTTP/1.1\r\nHost: ids\r\nUser-Agent: nikto/2.5\r\nConnection: close\r\n\r\n" >&3
        cat <&3 >/dev/null
        cp /usr/bin/sleep /tmp/probe && /tmp/probe 1'
k -n default wait pod/ids-probe --for=jsonpath='{.status.phase}'=Succeeded --timeout 2m
container=$(k -n default get pod ids-probe -o jsonpath='{.status.containerStatuses[0].containerID}')
container=${container#*://}
container=${container:0:12}
pod=$(k -n default get pod ids-probe -o jsonpath='{.metadata.uid}')
echo "probe container: $container, pod: $pod"

log "checking the collector's alerts"
check='
import json, sys
want, pod, node = sys.argv[1], sys.argv[2], sys.argv[3]
alerts = json.load(sys.stdin)["alerts"]
def show(a):
    p = a.get("process") or {}
    k = p.get("k8s") or {}
    return "%s %s (sensor %s, process %s, container %s, pod %s, k8s %s/%s container %s)" % (
        a["rule_id"], a["title"], a["sensor"], p.get("name"), p.get("container"), p.get("pod_uid"),
        k.get("namespace"), k.get("pod"), k.get("container"))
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
net_named = [a for a in net if named(a)]
print("naming the probe container and pod: network alert", bool(net), "| host alert", bool(host),
      "| naming default/ids-probe: network alert", bool(net_named), "| host alert", bool(host_named))
ok = bool(net_named) and bool(host_named)
sys.exit(0 if ok else 1)
'
for _ in $(seq 30); do
    if api "/api/alerts?limit=100" | py "$check" "$container" "$pod" "$node" >"$work/result"; then
        cat "$work/result"
        log "ok"
        exit 0
    fi
    sleep 2
done
cat "$work/result"
exit 1

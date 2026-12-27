#!/usr/bin/env bash
# Checks that a built `ids` starts and detects things on this machine.
# Usage: smoke-test.sh IDS_BINARY RULES_DIR   (as root: it captures on `lo`)
set -euo pipefail

ids=$(realpath "$1")
rules=$(realpath "$2")
cd "$(mktemp -d)"
fail() { echo "FAILED: $*" >&2; exit 1; }

. /etc/os-release
echo "== $PRETTY_NAME, $(uname -m), kernel $(uname -r)"
"$ids" --version

# Offline: the synthetic attacks are found.
"$ids" synth demo.pcap >/dev/null
"$ids" --rules "$rules" --no-alert-log pcap demo.pcap --json >found.jsonl 2>summary.txt
n=$(wc -l <found.jsonl)
[ "$n" -ge 20 ] || { cat summary.txt; fail "only $n alerts in the synthetic capture"; }
echo "offline: $n alerts"

# Live: a port scan of this machine is found.
"$ids" --rules "$rules" --alert-log live.jsonl sensor -i lo >sensor.log 2>&1 &
sensor=$!
sleep 2
for port in $(seq 20000 20060); do
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null || true
done
# It stops when systemd asks, also when no more packets arrive.
sleep 1
kill -TERM "$sensor"
for _ in $(seq 50); do
    kill -0 "$sensor" 2>/dev/null || break
    sleep 0.1
done
if kill -0 "$sensor" 2>/dev/null; then
    kill -KILL "$sensor"
    cat sensor.log
    fail "the sensor did not stop within 5 seconds"
fi
wait "$sensor" || { cat sensor.log; fail "the sensor stopped with an error"; }
grep -q BHV-PORTSCAN live.jsonl || { cat sensor.log; fail "the live port scan was missed"; }
echo "live: port scan found, stopped cleanly"

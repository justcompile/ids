# Network sensor

Live capture needs root, or read access to `/dev/bpf*` on macOS.

```sh
ids interfaces                                # list capture interfaces
sudo ids sensor -i en0                        # alerts to console + alerts.jsonl
sudo ids sensor -i eth0 --bpf "not port 22"   # with a capture filter
sudo ids sensor -i eth0,docker0,'br-*'        # several interfaces
```

On a container host, traffic between containers stays on their bridge (`docker0`, `br-…`, `podman0`, `cni0`) and never reaches `eth0`, so capture there too. `-i` takes several names, separated by commas or repeated, as does `interface = [...]` in `[sensor]`. A name with `*` or `?` is a pattern, and also matches interfaces created later. The sensor looks for new ones as soon as the kernel reports an interface added (on Linux; also every 10 s), so a pod's interface is usually captured before its programs start. It opens a named interface again if it goes away and comes back (`docker0` while Docker restarts). Patterns skip the loopback and pseudo-interfaces such as `any`; name those to capture them.

A packet seen on several interfaces, such as a container's veth and its bridge, is analysed once: copies seen on another interface within 50 ms are left out. `[sensor.filters]` sets a capture filter for some interfaces in place of `bpf`, by name or pattern:

```toml
[sensor]
interface = ["eth0", "br-*"]
[sensor.filters]
"br-*" = "not port 53"
```

On Linux the sensor also names the process on its own host behind each TCP connection it makes. The process ID, name, executable, user, systemd unit and container are added to network alerts as `process`:

```
[HIGH] NET-1010 SQL injection attempt (signature) 10.0.0.5:47620 -> 10.0.0.9:8080 [tcp] by sshd[3213] (exe python3.9) as www-data in nginx.service
```

The kernel reports each connection as it is made, through eBPF. That needs root or `CAP_BPF` and `CAP_PERFMON`, and Linux 5.8 or later with BTF. With `processes = "auto"` in `[sensor]` (the default) the sensor goes without where that is not possible; `true` makes it fail instead, and `false` turns it off. A process that renames itself is still recognised by its executable (`exe`), as above.

# systemd services

```sh
make linux                                        # or download a release binary
sudo packaging/install-systemd.sh target/linux/ids
sudoedit /etc/ids/ids.toml                        # HOME_NET at least
sudo systemctl enable --now ids-sensor@eth0       # sensor on eth0, or:
sudo systemctl enable --now ids-sensor            # on [sensor] interface = [...]
sudo systemctl enable --now ids-agent
sudo systemctl enable --now ids-server            # dashboard and collector
```

The script installs the binary in `/usr/local/bin` (a second argument changes the prefix). It also installs the rules in `/etc/ids/rules`, and `/etc/ids/ids.toml` if there is none (mode `0640`, group `ids`, because it may hold tokens). Finally it creates an `ids` system user and installs the units. Running it again upgrades the binary, units and shipped rules; your own rule files and config are kept.

| Unit | Runs as | Can |
|---|---|---|
| `ids-sensor@IFACE`, `ids-sensor` | `ids` | capture packets (`CAP_NET_RAW`), and see which process makes each connection through eBPF (`CAP_BPF`, `CAP_PERFMON`) |
| `ids-agent` | root | read every file and process (`CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`), and watch programs start through eBPF (`CAP_BPF`, `CAP_PERFMON`); the file system is read-only to it |
| `ids-server` | `ids` | listen on `server.listen` (a port below 1024 needs `CAP_NET_BIND_SERVICE` added) |

- **Where things are kept:** each unit keeps its alerts, baselines and downloaded threat lists in its own `/var/lib/ids/<unit>/` (`sensor-eth0`, `sensor`, `agent`, `server`), readable by its user only. Alerts are also in the journal: `journalctl -u ids-agent`.
- **Hardening:** `ProtectSystem=strict`, a system-call filter, no new privileges. `systemd-analyze security` rates each unit "OK" (1.5 to 2.6), and they run under SELinux on Rocky 9 without denials.
- **Changes:** `systemctl reload` applies rule and suppression changes; other config changes need `systemctl restart`.

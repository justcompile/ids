#!/bin/sh
# Installs ids as systemd services. Run as root from the repository:
#
#   sudo packaging/install-systemd.sh target/linux/ids
#
# Installs the binary, the rules in /etc/ids/rules (replacing the shipped
# files, keeping any others), /etc/ids/ids.toml if there is none, the ids
# user and the units. Enables nothing: see the messages at the end.
set -eu

bin=${1:?usage: install-systemd.sh BINARY [PREFIX]}
prefix=${2:-/usr/local}
root=${DESTDIR:-}
cd "$(dirname "$0")/.."

install -D -m 0755 "$bin" "$root$prefix/bin/ids"
install -d -m 0755 "$root/etc/ids/rules"
install -m 0644 rules/*.yaml "$root/etc/ids/rules/"
if [ ! -e "$root/etc/ids/ids.toml" ]; then
    # Tokens and feed keys may go in it: readable by root and ids only.
    install -m 0640 config/ids.example.toml "$root/etc/ids/ids.toml"
    created_config=1
fi
install -D -m 0644 packaging/systemd/ids.sysusers "$root/etc/sysusers.d/ids.conf"
install -d -m 0755 "$root/etc/systemd/system"
for unit in ids-sensor@.service ids-sensor.service ids-agent.service ids-server.service; do
    sed "s|/usr/local/bin/ids|$prefix/bin/ids|g" "packaging/systemd/$unit" > "$root/etc/systemd/system/$unit"
    chmod 0644 "$root/etc/systemd/system/$unit"
done

if [ -z "$root" ]; then
    systemd-sysusers /etc/sysusers.d/ids.conf
    [ -z "${created_config:-}" ] || chgrp ids /etc/ids/ids.toml
    systemctl daemon-reload
    "$prefix/bin/ids" --config /etc/ids/ids.toml --rules /etc/ids/rules rules check
fi

cat <<MSG

Installed. Edit /etc/ids/ids.toml (HOME_NET at least), then start what this
machine should run:

  systemctl enable --now ids-sensor@eth0    # network sensor, per interface
  systemctl enable --now ids-sensor         # or on [sensor] interface = [...]
  systemctl enable --now ids-agent          # host agent
  systemctl enable --now ids-server         # dashboard and collector

Alerts are in /var/lib/ids/<service>/alerts.jsonl and the journal
(journalctl -u ids-agent). After changing rules: systemctl reload <service>.
MSG

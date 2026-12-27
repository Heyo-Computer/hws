#!/bin/bash
# Prepare one host as a member of the NATS cluster. Starts nothing.
#
#   sudo ./install.sh <node>                   # a node named in the cluster file
#   ./install.sh render <node> <cluster> <dir> # only write the per-node config
#
# Before the first run, put the node's files from mint.sh in /etc/nats-fleet:
# cluster, accounts.conf, tls/route.crt, tls/route.key and tls/route-ca.crt.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
die() { echo "install: $*" >&2; exit 1; }

VERSION=2.14.4
SHA256=20f9d6a199560f243610908bcccea2e27e9f47213242d1c609ca46d1d73e91ea

value() { awk -v k="$1" '$1 == k { print $2 }' "$2"; }          # key file
address() { awk -v n="$1" '$1 == "node" && $2 == n { print $3 }' "$2"; } # node file

render() { # node cluster-file out-dir
    local node=$1 cluster=$2 out=$3 addr monitor
    addr=$(address "$node" "$cluster")
    [ -n "$addr" ] || die "$node is not in $cluster"
    monitor=$(value monitor "$cluster")
    printf 'server_name: "%s"\nhost: "%s"\nhttp: "127.0.0.1:%s"\n' \
        "$node" "$addr" "${monitor:-8222}" > "$out/node.conf"
    {
        printf 'name: "%s"\nhost: "%s"\nroutes: [\n' "$(value name "$cluster")" "$addr"
        awk -v n="$node" '$1 == "node" && $2 != n { printf "    \"tls://%s:6222\"\n", $3 }' "$cluster"
        printf ']\n'
    } > "$out/cluster-node.conf"
}

if [ "${1:-}" = render ]; then
    [ $# -eq 4 ] || die "usage: install.sh render <node> <cluster> <dir>"
    render "$2" "$3" "$4"
    exit
fi

[ $# -eq 1 ] || die "usage: install.sh <node>"
[ "$(id -u)" = 0 ] || die "run as root"
node=$1 etc=/etc/nats-fleet lib=/usr/local/lib/nats-fleet
[ -s "$etc/cluster" ] || die "$etc/cluster is missing: copy it from mint.sh's output for $node"
addr=$(address "$node" "$etc/cluster") host=$(value host "$etc/cluster")
[ -n "$addr" ] || die "$node is not in $etc/cluster"
ip -4 -o addr show | grep -qF " $addr/" || die "this host does not have $node's address, $addr"
for f in accounts.conf tls/route.crt tls/route.key tls/route-ca.crt; do
    [ -s "$etc/$f" ] || die "$etc/$f is missing: copy it from mint.sh's output for $node"
done

getent passwd nats-fleet >/dev/null ||
    useradd --system --home-dir /var/lib/nats-fleet --no-create-home --shell /usr/sbin/nologin nats-fleet
install -d -m 0755 "$lib"
install -d -m 0750 -g nats-fleet "$etc" "$etc/tls"

if [ "$("$lib/nats-server" --version 2>/dev/null || true)" != "nats-server: v$VERSION" ]; then
    tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
    name=nats-server-v$VERSION-linux-amd64
    curl -fsSL --max-time 120 -o "$tmp/$name.tar.gz" \
        "https://github.com/nats-io/nats-server/releases/download/v$VERSION/$name.tar.gz"
    echo "$SHA256  $tmp/$name.tar.gz" | sha256sum --check --quiet
    tar -xzf "$tmp/$name.tar.gz" -C "$tmp" "$name/nats-server"
    install -m 0755 "$tmp/$name/nats-server" "$lib/nats-server"
fi

install -m 0755 "$here/copy-cert.sh" "$lib/copy-cert.sh"
install -m 0644 "$here/nats-server.conf" "$etc/nats-server.conf"
render "$node" "$etc/cluster" "$etc"
chgrp nats-fleet "$etc/cluster" "$etc"/*.conf "$etc"/tls/route*
chmod 0640 "$etc/cluster" "$etc"/*.conf "$etc"/tls/route*
"$lib/copy-cert.sh" || die "app-lb has no usable certificate for $host on this host yet"
install -m 0644 "$here"/nats-fleet*.service "$here"/nats-fleet*.timer /etc/systemd/system/
sed "s/@HOST@/$host/" "$here/nats-fleet-cert.path" > /etc/systemd/system/nats-fleet-cert.path
systemctl daemon-reload
runuser -u nats-fleet -- "$lib/nats-server" --config "$etc/nats-server.conf" -t
systemctl enable --now nats-fleet-cert.path nats-fleet-cert.timer
echo "install: $node is ready. Start it with: systemctl enable --now nats-fleet"

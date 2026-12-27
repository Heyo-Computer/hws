#!/bin/sh
# Copy app-lb's certificate for the queue's name to where the broker reads it,
# and reload the broker if it changed. Run by nats-fleet-cert.service.
set -eu
cluster=${NATS_FLEET_CLUSTER:-/etc/nats-fleet/cluster}
host=$(awk '$1 == "host" { print $2 }' "$cluster")
[ -n "$host" ] || { echo "copy-cert: $cluster names no host" >&2; exit 1; }
src=${NATS_FLEET_CERTS:-/var/lib/app-lb/acme/certs}/$host
dst=${NATS_FLEET_TLS_DIR:-/etc/nats-fleet/tls}
group=${NATS_FLEET_GROUP:-nats-fleet}
umask 077

new=$(mktemp -d "$dst/.new.XXXXXX")
trap 'rm -rf "$new"' EXIT
cp "$src.crt.pem" "$new/client.crt"
cp "$src.key.pem" "$new/client.key"

# app-lb replaces the two files one after the other. A pair caught in between
# would stop the broker accepting anyone, so refuse it; systemd retries.
cert_pub=$(openssl x509 -in "$new/client.crt" -noout -pubkey)
key_pub=$(openssl pkey -in "$new/client.key" -pubout)
[ "$cert_pub" = "$key_pub" ] || { echo "copy-cert: certificate and key do not match yet" >&2; exit 1; }

if cmp -s "$new/client.crt" "$dst/client.crt" && cmp -s "$new/client.key" "$dst/client.key"; then
    exit 0
fi
chgrp "$group" "$new/client.crt" "$new/client.key"
chmod 0640 "$new/client.crt" "$new/client.key"
mv "$new/client.key" "$dst/client.key"
mv "$new/client.crt" "$dst/client.crt"
echo "copy-cert: installed $(openssl x509 -in "$dst/client.crt" -noout -enddate)"

if command -v systemctl >/dev/null && systemctl is-active --quiet nats-fleet; then
    systemctl reload nats-fleet
fi

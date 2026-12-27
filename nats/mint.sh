#!/bin/bash
# Create the cluster's signing keys, one .creds file per role, and the route
# certificates. Run it on the operator's own machine, not on a fleet host and
# not in a recorded session.
#
#   ./mint.sh <cluster> <dir>   # the filled-in cluster file, and a new
#                               # directory outside any git checkout
#   ./mint.sh routes <dir>      # new route certificates from the same route CA
#
# Uses `nsc` if it is installed, otherwise Docker. The output:
#
#   keys/        operator and account signing keys. Keep offline, back up.
#   route-ca/    the route CA's key. Same.
#   creds/       one file per role; each goes to that service and nowhere else.
#   hosts/<node>/  cluster, accounts.conf and tls/route*: that host's /etc/nats-fleet.
set -euo pipefail
die() { echo "mint: $*" >&2; exit 1; }
umask 077

[ $# -eq 2 ] || die "usage: mint.sh <cluster> <dir>, or mint.sh routes <dir>"
NSC_IMAGE=natsio/nats-box@sha256:5162fca0f56ebe6f78e612e1ded143ce978e088393476033020e6251358dba6f

# The lines of one kind in the cluster file, without the keyword or comments.
lines() { sed 's/#.*//' "$out/cluster" | awk -v k="$1" '$1 == k { $1 = ""; print substr($0, 2) }'; }

routes() {
    local node addr
    while read -r node addr; do
        mkdir -p "$out/hosts/$node/tls"
        openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
            -keyout "$out/hosts/$node/tls/route.key" -subj "/CN=$node" 2>/dev/null |
            openssl x509 -req -CA "$out/route-ca/ca.crt" -CAkey "$out/route-ca/ca.key" \
                -CAcreateserial -days 1825 -out "$out/hosts/$node/tls/route.crt" 2>/dev/null \
                -extfile <(printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth,clientAuth\n' "$addr")
        cp "$out/route-ca/ca.crt" "$out/hosts/$node/tls/route-ca.crt"
        cp "$out/cluster" "$out/hosts/$node/cluster"
    done < <(lines node)
}

if [ "$1" = routes ]; then
    out=$(cd "$2" && pwd)
    [ -s "$out/route-ca/ca.key" ] || die "$out has no route CA"
    routes
    echo "mint: new route certificates are in $out/hosts"
    exit
fi

[ -s "$1" ] || die "$1: no such cluster file (start from cluster.example)"
[ ! -e "$2" ] || die "$2 exists; new keys would orphan every credential made from the old ones"
mkdir -p "$2"
out=$(cd "$2" && pwd)
if git -C "$out" rev-parse --git-dir >/dev/null 2>&1; then
    rmdir "$out"
    die "$out is inside a git checkout"
fi
cp "$1" "$out/cluster"
name=$(lines name)
[ -n "$name" ] && [ -n "$(lines host)" ] && [ -n "$(lines node)" ] && [ -n "$(lines user)" ] ||
    die "the cluster file needs a name, a host, nodes and users"
mkdir "$out/keys" "$out/creds" "$out/hosts" "$out/route-ca"

nsc() {
    if type -P nsc >/dev/null; then
        command nsc --all-dirs "$out/keys" "$@"
    else
        docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
            -v "$out:$out" "$NSC_IMAGE" nsc --all-dirs "$out/keys" "$@"
    fi
}
quiet() { nsc "$@" >"$out/.log" 2>&1 || { cat "$out/.log" >&2; die "nsc $1 $2 failed"; }; }

quiet add operator --name "$name"
quiet add account --name SYS
quiet edit operator --system-account SYS

while read -r account disk <&3; do
    quiet add account --name "$account"
    quiet edit account --name "$account" --js-mem-storage 64M --js-disk-storage "$disk" --js-streams 20 --js-consumer 500
done 3< <(lines account)

mint_user() { # user account [pub=…] [sub=…]
    local user=$1 account=$2 limit args=()
    shift 2
    for limit; do
        case $limit in
            pub=*) args+=(--allow-pub "${limit#pub=}") ;;
            sub=*) args+=(--allow-sub "${limit#sub=}") ;;
            *) die "user $user: unknown setting $limit" ;;
        esac
    done
    quiet add user --account "$account" --name "$user" "${args[@]}"
    quiet generate creds --account "$account" --name "$user" --output-file "$out/creds/$user.creds"
}
mint_user admin SYS
while read -r -a user <&3; do mint_user "${user[@]}"; done 3< <(lines user)
quiet generate config --mem-resolver --sys-account SYS --config-file "$out/accounts.conf"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
    -keyout "$out/route-ca/ca.key" -out "$out/route-ca/ca.crt" -subj "/CN=$name NATS routes" 2>/dev/null
routes
while read -r node _; do cp "$out/accounts.conf" "$out/hosts/$node/accounts.conf"; done < <(lines node)
rm -f "$out/.log" "$out/accounts.conf"
echo "mint: done. Back up $out/keys and $out/route-ca somewhere offline."

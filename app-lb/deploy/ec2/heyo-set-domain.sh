#!/bin/sh
# Switch a configured app-lb host AMI instance to a domain and HTTPS — or to a
# different domain. Installed as /usr/local/sbin/heyo-set-domain.
#
#   sudo heyo-set-domain --domain edge1.example.com --acme-email ops@example.com \
#       [--route53-zone Z0123456789ABC] [--acme-staging]
#
# Point <domain> and *.<domain> (A records) at this host's public address
# first: Let's Encrypt validates over HTTP-01 for each hostname, or — with
# --route53-zone, when the instance role may write that zone — issues one
# wildcard certificate over DNS-01.
#
# Rewrites the ACME settings in /etc/app-lb/env, rewrites the supervisor units
# and re-applies the admin route as admin.<domain> (replacing the bare-address
# route of a host that had no domain). Deployments are kept. app-lb restarts,
# so in-flight requests are cut once.

set -eu

main() {

STAMP=/var/lib/heyo/firstboot.done
BOOTSTRAP=/usr/local/sbin/heyo-bootstrap-host
ENV=/etc/app-lb/env
UNIT=/etc/supervisor/conf.d/app-lb.conf
# The unit as it was before this script last replaced it, so a retry after a
# failed run still knows the host's name and address.
PREV=/var/lib/heyo/app-lb.conf.prev

info() { printf '==> %s\n' "$*" >&2; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

DOMAIN=""; ACME_EMAIL=""; ZONE=""; STAGING=0
while [ $# -gt 0 ]; do
    case "$1" in
        --domain)        shift; DOMAIN="${1:-}" ;;
        --acme-email)    shift; ACME_EMAIL="${1:-}" ;;
        --route53-zone)  shift; ZONE="${1:-}" ;;
        --acme-staging)  STAGING=1 ;;
        -h|--help)       sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 0 ;;
        *)               die "unknown argument: $1" ;;
    esac
    shift
done

[ "$(id -u)" = 0 ] || die "run as root (sudo heyo-set-domain ...)"
[ -e "$STAMP" ] || die "first boot has not completed; see journalctl -u heyo-firstboot"
case "$DOMAIN" in ''|*[!a-z0-9.-]*|.*|*.) die "--domain must be a lowercase hostname (edge1.example.com)" ;; esac
case "$ACME_EMAIL" in *@*.*) ;; *) die "--acme-email must be an email address (Let's Encrypt account contact)" ;; esac
case "$ZONE" in *[!A-Z0-9]*) die "--route53-zone must look like Z0123456789ABC" ;; esac

# The host's name and address are the ones first boot configured.
if [ -f "$UNIT" ]; then cp "$UNIT" "$PREV"; fi
[ -f "$PREV" ] || die "$UNIT is missing; this host was not configured by heyo-firstboot"
unit_value() { sed -n "s/^ *$1=\"\\([^\"]*\\)\".*/\\1/p" "$PREV" | head -1; }
HOST_ID="$(unit_value APP_LB_NAME)"
PUBLIC_IP="$(unit_value APP_LB_PUBLIC_IPS)"
[ -n "$HOST_ID" ] && [ -n "$PUBLIC_IP" ] || die "cannot read APP_LB_NAME / APP_LB_PUBLIC_IPS from $PREV"

# A failed check here costs nothing; a failed ACME order costs a backoff.
resolved="$(getent ahostsv4 "admin.$DOMAIN" 2>/dev/null | awk 'NR == 1 { print $1 }')"
if [ "$resolved" != "$PUBLIC_IP" ]; then
    warn "admin.$DOMAIN resolves to '${resolved:-nothing}', not $PUBLIC_IP. Certificates are issued only once DNS points here: add A records for $DOMAIN and *.$DOMAIN -> $PUBLIC_IP."
fi

info "ACME settings in $ENV"
umask 077
grep -v -e '^APP_LB_ACME_WILDCARD=' -e '^APP_LB_ROUTE53_ZONE_ID=' "$ENV" > "$ENV.tmp" || true
if [ -n "$ZONE" ]; then
    printf 'APP_LB_ACME_WILDCARD=%s\nAPP_LB_ROUTE53_ZONE_ID=%s\n' "$DOMAIN" "$ZONE" >> "$ENV.tmp"
fi
chmod 0600 "$ENV.tmp"
mv "$ENV.tmp" "$ENV"
umask 022

# bootstrap-host.sh keeps units it finds (writing `.new`); clear the ones it
# wrote so this run's settings take effect, as heyo-firstboot does.
for unit in heyvmd app-lb; do
    f="/etc/supervisor/conf.d/$unit.conf"
    if [ -f "$f" ] && grep -q '^; Written by bootstrap-host.sh' "$f"; then
        rm -f "$f" "$f.new"
    fi
done

set -- --stage configure --vm-api heyvm --id "$HOST_ID" --public-ip "$PUBLIC_IP" \
    --domain "$DOMAIN" --acme-email "$ACME_EMAIL"
[ "$STAGING" = 0 ] || set -- "$@" --acme-staging
sh "$BOOTSTRAP" "$@"
info "done: https://admin.$DOMAIN (sign in as before)"
}

main "$@"

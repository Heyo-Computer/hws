#!/bin/sh
# Publish an app-lb host AMI: copy it to every region that offers the
# nested-virtualization instance family and make each copy public.
#
#   app-lb/deploy/ec2/publish-ami.sh AMI_ID [--region us-west-2] [--regions auto|r1,r2] [--yes]
#
# Refuses an encrypted AMI (AWS cannot make one public). Copies keep the
# source's name, description and tags; a region that already has an AMI of
# that name reuses it, so a re-run finishes an interrupted publish.
#
# Making an AMI public needs the region's "block public access for AMIs"
# lifted. Where it is on, this lifts it, shares the AMI with everyone, and
# turns it back on — AMIs already public stay public under the block.
#
# Writes marketplace/ami-map.json ({"region": "ami-…"}) and rewrites the
# CloudFormation template's AWSAMIRegionMap to match. Asks before sharing anything publicly; --yes skips that.
# Set AWS_CLI to use another AWS CLI command, as for launch.sh.

set -eu

main() {

SOURCE=""; REGION="${AWS_REGION:-us-west-2}"; REGIONS=auto; YES=0
PROBE_TYPE="${PROBE_TYPE:-c8i.large}"

info() { printf '==> %s\n' "$*" >&2; }
step() { printf '    %s\n' "$*" >&2; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

here="$(cd "$(dirname "$0")" && pwd)"

while [ $# -gt 0 ]; do
    case "$1" in
        ami-*)      SOURCE="$1" ;;
        --region)   shift; REGION="${1:?--region needs a value}" ;;
        --regions)  shift; REGIONS="${1:?--regions needs auto or a comma list}" ;;
        --yes)      YES=1 ;;
        -h|--help)  sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 0 ;;
        *)          die "unknown argument: $1" ;;
    esac
    shift
done
[ -n "$SOURCE" ] || die "pass the AMI id to publish (from build-ami.sh)"

# shellcheck disable=SC2086 # AWS_CLI may be a multi-word command
awsr() { r="$1"; shift; ${AWS_CLI:-command aws} --region "$r" --output text "$@"; }

info "source $SOURCE in $REGION"
read -r name state <<EOF
$(awsr "$REGION" ec2 describe-images --image-ids "$SOURCE" --query 'Images[0].[Name,State]')
EOF
[ "$state" = available ] || die "$SOURCE is not available in $REGION (state: ${state:-missing})"
description="$(awsr "$REGION" ec2 describe-images --image-ids "$SOURCE" --query 'Images[0].Description')"
[ "$description" != None ] || description="$name"
encrypted="$(awsr "$REGION" ec2 describe-images --image-ids "$SOURCE" --query 'Images[0].BlockDeviceMappings[?Ebs].Ebs.Encrypted' | tr '\t' '\n' | sort -u)"
case "$encrypted" in False) ;; *) die "$SOURCE has encrypted snapshots ($encrypted); build with encrypt_boot=false (the default) to publish" ;; esac
step "name $name"

if [ "$REGIONS" = auto ]; then
    info "regions offering $PROBE_TYPE"
    targets=""
    for r in $(awsr "$REGION" ec2 describe-regions --query 'Regions[].RegionName' | tr '\t' '\n' | sort); do
        offered="$(awsr "$r" ec2 describe-instance-type-offerings --location-type region \
            --filters "Name=instance-type,Values=$PROBE_TYPE" --query 'length(InstanceTypeOfferings)' 2>/dev/null || echo 0)"
        [ "$offered" = 0 ] || targets="$targets $r"
    done
else
    targets="$(printf '%s' "$REGIONS" | tr ',' ' ')"
fi
case " $targets " in *" $REGION "*) ;; *) targets="$REGION $targets" ;; esac
# shellcheck disable=SC2086 # deliberate: a word list of region/AMI ids
targets="$(printf '%s\n' $targets | sort -u | tr '\n' ' ')"
step "$targets"

printf '\nPublish %s (%s) to every AWS account, in:\n  %s\n' "$SOURCE" "$name" "$targets" >&2
if [ "$YES" != 1 ]; then
    printf 'Make these AMIs public? [y/N] ' >&2
    answer=""
    { read -r answer </dev/tty; } 2>/dev/null || { printf '\n' >&2; die "no terminal to ask on; re-run with --yes"; }
    case "$answer" in y|Y|yes) ;; *) die "nothing published" ;; esac
fi

# ---- copies ---------------------------------------------------------------------
map=""
for r in $targets; do
    if [ "$r" = "$REGION" ]; then
        ami="$SOURCE"
    else
        ami="$(awsr "$r" ec2 describe-images --owners self --filters "Name=name,Values=$name" --query 'Images[0].ImageId')"
        case "$ami" in
            ami-*) step "$r: reusing $ami" ;;
            *) ami="$(awsr "$r" ec2 copy-image --source-region "$REGION" --source-image-id "$SOURCE" \
                    --name "$name" --description "$description" --copy-image-tags --query ImageId)"
               step "$r: copying to $ami" ;;
        esac
    fi
    map="$map $r=$ami"
done

info "waiting for copies (this can take 10–30 minutes)"
for pair in $map; do
    r="${pair%%=*}"; ami="${pair#*=}"
    n=0
    until [ "$(awsr "$r" ec2 describe-images --image-ids "$ami" --query 'Images[0].State')" = available ]; do
        n=$((n + 1))
        [ "$n" -lt 240 ] || die "$r: $ami not available after an hour"
        [ "$(awsr "$r" ec2 describe-images --image-ids "$ami" --query 'Images[0].State')" != failed ] || die "$r: copy $ami failed"
        sleep 15
    done
    step "$r: $ami available"
done

# ---- public ---------------------------------------------------------------------
info "sharing publicly"
for pair in $map; do
    r="${pair%%=*}"; ami="${pair#*=}"
    blocked="$(awsr "$r" ec2 get-image-block-public-access-state --query ImageBlockPublicAccessState)"
    if [ "$blocked" = block-new-sharing ]; then
        awsr "$r" ec2 disable-image-block-public-access >/dev/null
        n=0
        until [ "$(awsr "$r" ec2 get-image-block-public-access-state --query ImageBlockPublicAccessState)" = unblocked ]; do
            n=$((n + 1)); [ "$n" -lt 80 ] || die "$r: block public access did not lift within 20 minutes"
            sleep 15
        done
    fi
    awsr "$r" ec2 modify-image-attribute --image-id "$ami" --launch-permission 'Add=[{Group=all}]'
    if [ "$blocked" = block-new-sharing ]; then
        awsr "$r" ec2 enable-image-block-public-access --image-block-public-access-state block-new-sharing >/dev/null
    fi
    public="$(awsr "$r" ec2 describe-images --image-ids "$ami" --query 'Images[0].Public')"
    [ "$public" = True ] || die "$r: $ami is not public after sharing (Public=$public)"
    step "$r: $ami public"
done

# ---- map ----------------------------------------------------------------------------
out="$here/marketplace/ami-map.json"
mkdir -p "$here/marketplace"
{
    printf '{\n  "name": "%s",\n  "images": {' "$name"
    sep=""
    # shellcheck disable=SC2086 # deliberate: a word list of region/AMI ids
    for pair in $(printf '%s\n' $map | sort); do
        printf '%s\n    "%s": "%s"' "$sep" "${pair%%=*}" "${pair#*=}"
        sep=","
    done
    printf '\n  }\n}\n'
} > "$out"
info "wrote $out"
cat "$out"

# The template's AWSAMIRegionMap, between its BEGIN/END markers.
template="$here/marketplace/heyo-app-lb-host.cfn.yaml"
{
    sed '/# BEGIN AWSAMIRegionMap/q' "$template"
    printf '  AWSAMIRegionMap:\n'
    # shellcheck disable=SC2086 # deliberate: a word list of region/AMI ids
    for pair in $(printf '%s\n' $map | sort); do
        printf '    %s:\n      AMI: %s\n' "${pair%%=*}" "${pair#*=}"
    done
    sed -n '/# END AWSAMIRegionMap/,$p' "$template"
} > "$template.tmp"
mv "$template.tmp" "$template"
info "updated AWSAMIRegionMap in $template"
}

main "$@"

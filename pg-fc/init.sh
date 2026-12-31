#!/bin/sh
# PID 1 inside the Firecracker microVM.
#
# Responsibilities, in order:
#   1. Mount the kernel pseudo-filesystems a normal init would set up.
#   2. Mount the persistent data volume at /workspace (formatting it on first
#      boot if it has no filesystem yet).
#   3. Initialize the Postgres cluster in $PGDATA if it doesn't exist.
#   4. exec postgres so it inherits PID 1 and receives the VM's signals
#      (a clean shutdown on SIGTERM, reaping handled by postgres itself).
#
# Anything that exits PID 1 panics the kernel, so failures here are fatal by
# design — we let `set -e` halt and the boot log shows where.

set -e

# The kernel hands PID 1 a minimal PATH, and Docker's `ENV PATH` does NOT apply
# on the Firecracker boot path (no container runtime sets it up). The versioned
# Postgres binaries live in /usr/lib/postgresql/<major>/bin, so without this
# `gosu postgres initdb` fails with "initdb: executable file not found in $PATH"
# and PID 1 exits → kernel panic. Establish a sane base PATH and prepend every
# installed major's bin dir (glob stays literal and is skipped if none match).
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
for pgbin in /usr/lib/postgresql/*/bin; do
    [ -d "$pgbin" ] && PATH="$pgbin:$PATH"
done

# The block device Firecracker exposes for the data volume. Override via the
# kernel cmdline (e.g. `pgdata_dev=/dev/vdc`) when the drive ordering differs.
DATA_DEV="${pgdata_dev:-/dev/vdb}"
WORKSPACE=/workspace
PGDATA="${PGDATA:-/workspace/pgdata}"
# Initial filesystem size on a blank data device — thin provisioning. The
# device size (PG_VM_POOL_DATA_DISK_GB) is only a *cap*: the filesystem starts
# this small and the grow watcher (below) extends it online as the database
# approaches capacity. The host's sparse-file allocation can never exceed the
# filesystem's high-water mark (ext4 never touches blocks past its own end), so
# this also bounds how much host disk one VM can strand — and skips the ~1GB of
# ext4 metadata a full-device format writes up front. Override via the kernel
# cmdline (`pgdata_init_mb=8192`).
#
# 2048 is a sized choice, not a guess: at 2GB the fixed floors — ~100MB ext4
# metadata/journal, fs/8 = 256MB swap, the 256MB max_wal_size floor (below),
# ~40MB fresh cluster — commit ~0.65GB (~32%), leaving ~1GB of data room
# before the pooler's device-grow trigger. Matches the pooler's default
# PG_VM_POOL_DATA_DISK_GB=2 (fs == device at birth) and reclaim-disks.sh's
# MIN_FS_MB shrink floor; change the three together.
INIT_FS_MB=2048

echo "[init] mounting pseudo-filesystems"
mount -t proc     proc     /proc      2>/dev/null || true
mount -t sysfs    sysfs    /sys       2>/dev/null || true
mount -t devtmpfs devtmpfs /dev       2>/dev/null || true
mount -t tmpfs    tmpfs    /run       2>/dev/null || true
mount -t tmpfs    tmpfs    /tmp       2>/dev/null || true

# Read-only rootfs support.
#
# heyvm can attach one shared base image to every VM read-only
# (HEYO_FC_SHARED_ROOTFS), which removes a ~400-600MB per-VM copy from every
# boot — the single largest item in a cold start — and the tens of GB of
# duplicated rootfs that copy leaves on the host. The image is already
# disposable by design: the database lives on /workspace and everything else
# this script writes is a tmpfs. What is left is /etc, which heyvm mutates at
# runtime (its /etc/hosts injection) and which Postgres reads at startup.
#
# So when / is read-only, shadow /etc with a writable tmpfs copy. A copy rather
# than an overlay mount: overlayfs needs CONFIG_OVERLAY_FS in the guest kernel,
# and /etc is a couple of MB, so the copy costs milliseconds and depends on
# nothing. Detected rather than configured — the same image has to boot on
# hosts that share the rootfs and hosts that still hand out a private rw copy.
if touch /.rw-probe 2>/dev/null; then
    rm -f /.rw-probe
else
    echo "[init] rootfs is read-only: shadowing /etc with a writable tmpfs copy"
    mkdir -p /run/etc-rw
    # /etc must arrive complete: passwd/group decide whether `gosu postgres`
    # resolves at all, so a partial copy is a boot failure, not a degradation.
    if ! cp -a /etc/. /run/etc-rw/ 2>/dev/null; then
        echo "[init] FATAL: could not copy /etc into tmpfs"
        exit 1
    fi
    if ! mount --bind /run/etc-rw /etc; then
        echo "[init] FATAL: could not bind writable /etc over the read-only one"
        exit 1
    fi
    # Postgres' account home. Empty in this image (PGDATA is on /workspace),
    # but psql and friends expect to be able to write a history/dotfile there,
    # and an EROFS from a read-only home is an obscure way to fail.
    if [ -d /var/lib/postgresql ]; then
        mkdir -p /run/pgsql-home
        cp -a /var/lib/postgresql/. /run/pgsql-home/ 2>/dev/null || true
        mount --bind /run/pgsql-home /var/lib/postgresql 2>/dev/null || true
    fi
fi

# /dev/shm: where Postgres puts its DYNAMIC shared memory segments (parallel
# query, parallel index builds) whenever a cluster's `dynamic_shared_memory_type`
# is `posix`. devtmpfs carries device nodes only, so without this explicit mount
# the directory does not exist at all — and because nothing reconciled the
# cluster's DSM setting against what the guest could actually provide, that
# broke boots in two different ways (both observed 2026-08-21):
#
#   · a FRESH initdb probed POSIX shm, failed, and baked
#     `dynamic_shared_memory_type = sysv` permanently into that cluster's
#     postgresql.conf ("selecting dynamic shared memory implementation ... sysv");
#   · a RESTORED cluster whose conf already said `posix` could not start AT ALL:
#     `FATAL: could not open shared memory segment "/PostgreSQL.<n>": No such
#     file or directory`, then `database system is shut down`. No timeout is
#     involved — the boot simply never produces a listener, so it burns the
#     pooler's full ready budget and reads as a bring-up timeout.
#
# Sized at half of RAM (the kernel's own tmpfs default). That is a CAP, not a
# reservation: pages are charged only as segments are actually created, so it
# does not interact with the strict overcommit set below.
#
# DSM_TYPE carries the outcome down to the generated tuning conf, which pins the
# cluster's setting to what this VM can really do on EVERY boot — in both
# directions. That reconciliation is the actual fix: baking a DSM type at initdb
# time and never revisiting it is what let a cluster outlive the assumption.
mkdir -p /dev/shm
if mount -t tmpfs -o mode=1777,size=50% tmpfs /dev/shm 2>/dev/null; then
    DSM_TYPE=posix
else
    DSM_TYPE=sysv
    echo "[init] WARNING: /dev/shm not mounted — pinning dynamic_shared_memory_type=sysv"
fi

# --- temp-file scratch on tmpfs (RAM) ----------------------------------------
# Postgres spills large sorts/hashes/CTEs/index-builds to temp files. On the
# persistent data disk those blocks are stranded forever — the guest issues no
# discard on that volume — so one big query permanently bloats the sparse host
# disk toward its cap, and only an offline fstrim/reap gets it back. Put temp
# files on a RAM tmpfs instead (linked in below, once PGDATA exists): they never
# touch the persistent disk, and spill I/O is faster. `size=` is a hard cap and a
# *ceiling, not a reservation* — an empty tmpfs uses no RAM, it only grows with
# actual spill — so a runaway query hits ENOSPC (or temp_file_limit first) and
# errors, rather than swapping or OOMing the VM. Sized as a share of RAM; ample
# on a large VM, and temp_file_limit (below) bounds per-session use under it.
PGTMP=/run/pgsql_tmp
mkdir -p "$PGTMP"
if mount -t tmpfs -o size=50%,mode=0700,nosuid,nodev tmpfs "$PGTMP" 2>/dev/null; then
    chown postgres:postgres "$PGTMP"
else
    echo "[init] WARNING: tmpfs mount for $PGTMP failed; temp files will use the data disk"
fi

# Pull cmdline overrides (pgdata_dev=...) into the environment if Firecracker
# passed them as boot args. /proc must be mounted first (done above).
for arg in $(cat /proc/cmdline); do
    case "$arg" in
        pgdata_dev=*) DATA_DEV="${arg#pgdata_dev=}" ;;
        pgdata_init_mb=*) INIT_FS_MB="${arg#pgdata_init_mb=}" ;;
    esac
done

if [ -b "$DATA_DEV" ]; then
    echo "[init] data volume $DATA_DEV present"
    # Format on first boot only: blkid prints nothing for an unformatted device.
    # Format only INIT_FS_MB of the device (thin provisioning, see above); the
    # 4k block size is pinned so the block math here and in the grow watcher
    # agrees regardless of mkfs heuristics.
    if ! blkid "$DATA_DEV" >/dev/null 2>&1; then
        dev_mb=$(($(blockdev --getsize64 "$DATA_DEV") / 1024 / 1024))
        fs_mb="$INIT_FS_MB"
        [ "$fs_mb" -gt "$dev_mb" ] && fs_mb="$dev_mb"
        echo "[init] $DATA_DEV is blank, creating ${fs_mb}MB ext4 filesystem (device cap ${dev_mb}MB)"
        # ^orphan_file,^metadata_csum_seed: these disks are maintained from the
        # HOST (reclaim-disks.sh fscks, shrinks, and hole-punches them), so the
        # feature set must stay within what a host e2fsprogs <= 1.46 understands.
        # Both features are e2fsprogs-1.47 newcomers that newer images would
        # silently enable by default — and one host with older tools than the
        # guest then fails fsck on EVERY disk, disabling reclaim fleet-wide.
        mkfs.ext4 -q -L pgdata -b 4096 -O '^orphan_file,^metadata_csum_seed' \
            "$DATA_DEV" $((fs_mb * 256))
    fi
    echo "[init] mounting $DATA_DEV at $WORKSPACE"
    # `discard`: issue TRIM inline as ext4 frees blocks (recycled WAL, dropped
    # relations, vacuumed pages) so they're returned to the sparse host file
    # instead of ratcheting the on-disk footprint toward the provisioned cap. A
    # no-op if the virtio-blk device doesn't advertise discard (harmless), so
    # it's safe to set unconditionally; where the drive *does* pass TRIM through,
    # the data disk now self-reclaims live instead of only via offline fstrim.
    mount -o discard "$DATA_DEV" "$WORKSPACE"
else
    # The missing disk may contain a physical seed inhibit. The rootfs can be
    # regenerated at boot, so a rootfs marker cannot establish that it is safe
    # to initialize a replacement cluster. Keep management alive, not PG.
    echo "[init] persistent data volume $DATA_DEV missing; refusing rootfs database fallback"
    echo "HEYVM_READY"
    exec /bin/sh
fi

# A physical plan is a durable boot inhibit. Run this before any mkdir, chown,
# initdb, or configuration write can mutate an interrupted candidate. Exit 10
# means the activated standby was re-verified; 20 means keep the management
# console available but do not start (and, especially, do not initialize) PG.
PHYSICAL_ACTIVE=0
set +e
/usr/local/bin/pg-fc-physical boot-check
physical_boot_rc=$?
set -e
case "$physical_boot_rc" in
    0) ;;
    10) PHYSICAL_ACTIVE=1 ;;
    *)
        echo "[init] physical standby inhibited (boot-check rc=$physical_boot_rc)"
        echo "HEYVM_READY"
        exec /bin/sh
        ;;
esac

# --- swap + overcommit: survive ingest memory spikes -------------------------
# Bulk loads (~1GB COPY + sorted INSERT) can transiently outgrow a small VM's
# RAM. Without swap the kernel OOM killer SIGKILLs a backend and takes the
# whole cluster through crash-restart — the "postgres died inside a live VM"
# case. Two-part fix, applied only when the persistent disk is present:
#   1. A swapfile on the data disk as an emergency spillway (sized to RAM,
#      capped by disk headroom): spikes page out and slow down instead of
#      killing the server.
#   2. vm.overcommit_memory=2 (the setting the Postgres docs recommend for
#      dedicated hosts): allocations beyond swap + 90% RAM *fail*, so the one
#      offending query gets a clean "out of memory" error instead of the OOM
#      killer choosing a victim.
if [ -b "$DATA_DEV" ]; then
    SWAPFILE="$WORKSPACE/swapfile"
    if [ ! -f "$SWAPFILE" ]; then
        mem_mb=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo)
        avail_mb=$(df -Pm "$WORKSPACE" | awk 'NR==2 {print $4}')
        swap_mb=$mem_mb
        [ "$swap_mb" -gt 2048 ] && swap_mb=2048
        # Never let swap eat more than an eighth of the *filesystem* (not the
        # device — the fs starts small under thin provisioning and the device
        # size is just the cap), and only create it with 2x headroom so it
        # can't crowd out the data it exists to save. Created once at first
        # boot, so on a thin fs it starts small (256MB on the 2GB initial fs)
        # and stays that size as the fs grows — it's an emergency spillway,
        # not a working set.
        disk_eighth=$(df -Pm "$WORKSPACE" | awk 'NR==2 {print int($2/8)}')
        [ "$swap_mb" -gt "$disk_eighth" ] && swap_mb="$disk_eighth"
        if [ "$avail_mb" -gt $((swap_mb * 2)) ]; then
            echo "[init] creating ${swap_mb}MB swapfile at $SWAPFILE"
            if ! fallocate -l "${swap_mb}M" "$SWAPFILE" 2>/dev/null; then
                dd if=/dev/zero of="$SWAPFILE" bs=1M count="$swap_mb" 2>/dev/null
            fi
            chmod 600 "$SWAPFILE"
            mkswap "$SWAPFILE" >/dev/null
        else
            echo "[init] WARNING: not enough free disk for a ${swap_mb}MB swapfile, skipping"
        fi
    fi
    if [ -f "$SWAPFILE" ]; then
        swapon "$SWAPFILE" 2>/dev/null || echo "[init] WARNING: swapon $SWAPFILE failed"
    fi
    # Strict overcommit only alongside swap: ratio first, then the mode switch.
    # Swappiness 10 keeps the swapfile as a pressure valve, not a working set.
    if swapon --show 2>/dev/null | grep -q .; then
        echo 90 > /proc/sys/vm/overcommit_ratio   2>/dev/null || true
        echo 2  > /proc/sys/vm/overcommit_memory  2>/dev/null || true
        echo 10 > /proc/sys/vm/swappiness         2>/dev/null || true
    fi
fi

mkdir -p "$PGDATA"
# Recursive chown scales with the FILE COUNT of the whole database — on a
# populated cluster it was a multi-second tax on EVERY boot, straight onto the
# client's cold-start latency. Ownership only ever needs fixing once (first
# boot, or a disk adopted by restore/readopt surgery), so probe $PGDATA's
# owner and skip the walk when it is already postgres. Caveat accepted: a
# chown interrupted mid-walk (crash during first boot) can leave $PGDATA
# flipped while some children are not, and this guard would then skip the
# repair — but Postgres fails loudly on the EPERM in that state, and
# `chown -R postgres:postgres /workspace` from a rescue exec fixes it; that
# rare recovery beats paying the full walk on every clean boot.
if [ "$(stat -c %U "$PGDATA" 2>/dev/null)" != "postgres" ]; then
    chown -R postgres:postgres "$WORKSPACE"
fi
chmod 700 "$PGDATA"

# Initialize the cluster the first time this volume is used.
if [ ! -s "$PGDATA/PG_VERSION" ]; then
    echo "[init] initializing new Postgres cluster in $PGDATA"
    # `trust` host auth: initdb never sets a superuser password, so scram over
    # TCP would lock every client out. The microVM isn't directly reachable —
    # the only path in is the per-schema iroh tunnel the pooler opens, which is
    # the real security boundary here. Set a password and switch this back to
    # scram-sha-256 for any deployment where the VM's 5432 is broadly reachable.
    gosu postgres initdb --pgdata="$PGDATA" --encoding=UTF8 --auth-host=trust
fi

# Reconcile the network-facing config on EVERY boot, not just first init. Two
# reasons this must be idempotent and self-healing:
#   1. The pooler stops VMs with an unclean kill (no clean Postgres shutdown).
#      ext4 delayed allocation means a first-boot append to postgresql.conf that
#      was never fsync'd can be left as NUL bytes on disk after that kill, and
#      Postgres then refuses to start ("syntax error ... near token"). Stripping
#      NULs here repairs a config the previous boot corrupted.
#   2. A config lost to corruption (or an image whose base conf lacks these)
#      is restored rather than leaving the VM unreachable.
# Postgres data itself is WAL/fsync-protected; only these plain config appends
# are at risk, so healing them is enough. `sync` at the end makes the repaired
# files durable before we hand control to Postgres.
heal_line() {
    # heal_line <file> <match-prefix> <full-line>
    # Drop any NUL bytes, then ensure exactly the desired directive is present.
    file="$1"; prefix="$2"; line="$3"
    if [ -f "$file" ]; then
        tr -d '\000' < "$file" > "$file.heal" && mv "$file.heal" "$file"
    fi
    if ! grep -q "^$prefix" "$file" 2>/dev/null; then
        echo "$line" >> "$file"
    fi
}
# Listen on all interfaces so the host/tunnel can reach it.
heal_line "$PGDATA/postgresql.conf" "listen_addresses" "listen_addresses = '*'"
heal_line "$PGDATA/pg_hba.conf" "host all all 0.0.0.0/0 trust" "host all all 0.0.0.0/0 trust"
# pg_hba's `all` database keyword does NOT match a *physical* replication
# connection. Logical replication names a database, so it is already covered by
# the line above — but a future physical standby, or a `psql "replication=true"`
# diagnostic, would fail with a confusing "no pg_hba.conf entry for replication
# connection", so make the record explicit.
heal_line "$PGDATA/pg_hba.conf" "host replication all 0.0.0.0/0 trust" "host replication all 0.0.0.0/0 trust"

# --- resource-scaled tuning -------------------------------------------------
# Postgres is the only tenant of this VM, so size it from what the guest
# actually has rather than initdb's one-size-fits-nothing defaults. Reading
# RAM/CPUs/disk at boot (instead of baking values into the image) means one
# image serves every PG_VM_POOL_SIZE_CLASS, and a VM whose size class changes
# across a stop/start picks up correct values on the next boot — which is why
# this file is REGENERATED every boot, not healed: stale numbers from a
# previous size are overwritten, and NUL corruption from an unclean kill
# (see above) fixes itself the same way. Only the include directive in
# postgresql.conf needs heal_line.
mem_mb=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo)
cpus=$(nproc 2>/dev/null || echo 1)

# Workload (Quickstore): single app, bulk COPY loads into temp tables, jsonb
# analytics + point lookups, datasets up to ~1GB, no replication, and the
# pooler already stops VMs with an unclean kill (crash-safe by design).
shared_buffers_mb=$((mem_mb / 4))
effective_cache_mb=$((mem_mb * 3 / 4))
# Sorts/aggregations benefit from generous work_mem; concurrency is low (one
# app through the pooler), but cap it so many sessions can't OOM a big VM.
# Sized at mem/32: Quickstore's count/validation queries lean on hashed
# subplans (per-row NOT EXISTS anti-joins collapse into one in-memory hash
# only when the ref table's hash fits in work_mem × hash_mem_multiplier) —
# too small and the planner silently degrades to per-row rescans.
work_mem_mb=$((mem_mb / 32)); [ "$work_mem_mb" -gt 256 ] && work_mem_mb=256
[ "$work_mem_mb" -lt 4 ] && work_mem_mb=4
# Index builds / VACUUM after bulk loads.
maint_mem_mb=$((mem_mb / 8)); [ "$maint_mem_mb" -gt 1024 ] && maint_mem_mb=1024
# COPY ingest lands in ON COMMIT DROP temp tables first (temp_buffers, not
# shared_buffers).
temp_buffers_mb=$((mem_mb / 32)); [ "$temp_buffers_mb" -gt 128 ] && temp_buffers_mb=128
# Parallel query only helps with >1 vCPU; on 1 it just context-switches.
# cpus-1 workers + the leader saturates the VM for one analytics query at a
# time — the right trade for single-tenant count/scan bursts.
gather_workers=$((cpus - 1))
[ "$gather_workers" -gt 4 ] && gather_workers=4

# --- connection budget vs. per-backend memory -------------------------------
# max_connections was previously left at initdb's 100 for every size class,
# while the knobs above scale with RAM: going micro→large takes work_mem 4MB→
# 256MB and temp_buffers 16MB→128MB with the connection ceiling unmoved. The
# per-backend appetite grows ~64x, the concurrency bound doesn't, and nothing
# reconciles the two.
#
# That gap is load-bearing here because of the strict overcommit set above:
# vm.overcommit_memory=2 makes the kernel refuse any allocation past
# CommitLimit = swap + overcommit_ratio% of RAM, and CommitLimit is charged
# against *committed* address space, not RSS. So the failure mode is an
# allocation/fork error (and a client connect refused with no protocol reply)
# while `free`/metrics still show RAM to spare — a VM that looks idle right up
# until it stops accepting connections.
#
# Reconcile them: pick a concurrency ceiling, then size the per-backend knobs
# to fit inside what CommitLimit can actually honor at that ceiling.
os_reserve_mb=$((mem_mb / 16)); [ "$os_reserve_mb" -lt 256 ] && os_reserve_mb=256
backend_budget_mb=$((mem_mb - shared_buffers_mb - os_reserve_mb))
[ "$backend_budget_mb" -lt 64 ] && backend_budget_mb=64
# Start from what the vCPU count can usefully service...
max_conns=$((cpus * 25))
[ "$max_conns" -lt 100 ] && max_conns=100
[ "$max_conns" -gt 200 ] && max_conns=200
# ...then refuse to advertise more than the budget can actually honor. A
# backend needs ~10MB of process overhead before any tunable, plus the 8MB
# temp_buffers floor below. Advertising connections past that point doesn't buy
# concurrency, it just moves the failure: the kernel refuses an allocation deep
# inside a transaction instead of Postgres cleanly refusing the connection at
# the door. Prefer the clean refusal — that's what max_connections is for.
affordable=$((backend_budget_mb / 18))
[ "$max_conns" -gt "$affordable" ] && max_conns=$affordable
[ "$max_conns" -lt 25 ] && max_conns=25
per_conn_mb=$((backend_budget_mb / max_conns))
[ "$per_conn_mb" -lt 12 ] && per_conn_mb=12
# Split the allowance. temp_buffers is charged first and is *sticky* — once a
# session touches a temp table its temp_buffers stay allocated until the
# session ends, so with ON COMMIT DROP ingest it is committed per backend for
# real. work_mem is transient (allocated as a sort/hash grows), so it takes
# what's left rather than being budgeted at full worst-case concurrency.
tb_cap=$((per_conn_mb / 2))
[ "$temp_buffers_mb" -gt "$tb_cap" ] && temp_buffers_mb=$tb_cap
[ "$temp_buffers_mb" -lt 8 ] && temp_buffers_mb=8
wm_cap=$((per_conn_mb - temp_buffers_mb))
[ "$work_mem_mb" -gt "$wm_cap" ] && work_mem_mb=$wm_cap
[ "$work_mem_mb" -lt 4 ] && work_mem_mb=4
# Autovacuum workers inherit maintenance_work_mem when autovacuum_work_mem is
# left at -1: 3 workers x 1GB on a large VM, all against the same CommitLimit.
# Give them their own, smaller allowance and leave maintenance_work_mem for
# the foreground index builds it was sized for.
autovac_mem_mb=$((maint_mem_mb / 4)); [ "$autovac_mem_mb" -gt 256 ] && autovac_mem_mb=256
[ "$autovac_mem_mb" -lt 16 ] && autovac_mem_mb=16

# WAL budget. Disk-full is the one crash this VM cannot recover from on its
# own: ENOSPC on a WAL write is a PANIC, and the end-of-recovery checkpoint
# needs WAL space too, so a full disk means a crash loop until someone grows
# the volume. Peak usage is a Quickstore bulk import, where the COPY temp
# table (~1x dataset), the destination sheet table (~1x), WAL, and the
# swapfile all share this disk at once. WAL gets disk/8 — a soft cap that
# only overshoots when checkpoints lag — leaving ~2x-dataset headroom plus
# swap (also capped at disk/8, above). The 256MB floor trades checkpoint
# frequency for safety on tiny disks: worst case is more checkpoints during a
# big load, never a WAL-full PANIC. (Was 512MB when disks started at 4GB;
# halved with the 2GB initial size so the floor stays disk/8, not disk/4 —
# the same proportional budget, one checkpoint-frequency notch tighter.)
# Both are derived from the *current filesystem* size, not the device: under
# thin provisioning the fs starts small and grows, and the grow watcher (below)
# recomputes + SIGHUPs these whenever the filesystem changes size — its own
# growth steps and heyvmd's online resize alike — so they track the space that
# actually exists. Shared helpers so boot and watcher can't drift apart.
wal_mb_for() {
    v=$(($1 / 8))
    [ "$v" -lt 256 ] && v=256
    [ "$v" -gt 4096 ] && v=4096
    echo "$v"
}
# Cap per-session spill: a runaway sort exhausting temp space only errors
# that query, never the whole cluster. Temp *tables* don't count against this
# — they're ordinary relation files, budgeted in the arithmetic above.
#
# Temp files live on the tmpfs scratch (see the top of this script), so this
# ceiling bounds per-session *RAM* rather than persistent disk; it must stay
# under the tmpfs size cap so one session can't fill the tmpfs and starve
# others. Clamp like max_wal_size: an unbounded disk/4 is far too much RAM to
# let a single query pin. 4GB still allows big spills; the 1GB floor keeps
# small VMs usable. (If the tmpfs mount ever fails and temp falls back to the
# data disk, this same bound also caps the on-disk strand, so it's the right
# guard either way.)
temp_mb_for() {
    v=$(($1 / 4))
    [ "$v" -lt 1024 ] && v=1024
    [ "$v" -gt 4096 ] && v=4096
    echo "$v"
}
# WAL an INACTIVE replication slot may pin before Postgres invalidates it.
# This is the guard that stops a dead subscriber — or a primary whose replica
# went away for good — from filling the data disk: without it an inactive slot
# retains WAL forever and the VM dies of ENOSPC, which is a cluster-wide PANIC
# with no way back in (even booting to fix it needs disk). A slot that crosses
# this is marked `lost` and its replica has to be re-seeded, which is strictly
# the better failure: lose the replica, keep the primary.
#
# Same disk/8 budget as max_wal_size, so worst case WAL + slot is disk/4 and
# the bulk-import headroom the arithmetic above reserves is preserved.
slot_keep_mb_for() {
    wal_mb_for "$1"
}
max_wal_mb=512
temp_limit_mb=1024
slot_keep_mb=512
if [ -b "$DATA_DEV" ] && mountpoint -q "$WORKSPACE" 2>/dev/null; then
    disk_mb=$(df -Pm "$WORKSPACE" | awk 'NR==2 {print $2}')
    max_wal_mb=$(wal_mb_for "$disk_mb")
    temp_limit_mb=$(temp_mb_for "$disk_mb")
    slot_keep_mb=$(slot_keep_mb_for "$disk_mb")
fi
# Rewrite the disk-derived knobs in the generated tuning file for the
# filesystem as it is now, sized exactly as boot sizes them (df -Pm of the
# mount), and SIGHUP Postgres to apply them. All three are reload-safe. A
# no-op before Postgres has written its pid file: boot tuning already matches.
retune_disk_knobs() {
    _mb=$(df -Pm "$WORKSPACE" 2>/dev/null | awk 'NR==2 {print $2}')
    [ -n "$_mb" ] || return 1
    sed -i \
        -e "s/^max_wal_size = .*/max_wal_size = $(wal_mb_for "$_mb")MB/" \
        -e "s/^temp_file_limit = .*/temp_file_limit = $(temp_mb_for "$_mb")MB/" \
        -e "s/^max_slot_wal_keep_size = .*/max_slot_wal_keep_size = $(slot_keep_mb_for "$_mb")MB/" \
        "$PGDATA/heyvm-tuning.conf" 2>/dev/null
    chown postgres:postgres "$PGDATA/heyvm-tuning.conf" 2>/dev/null
    _pg_pid=$(head -n1 "$PGDATA/postmaster.pid" 2>/dev/null)
    [ -n "$_pg_pid" ] && kill -HUP "$_pg_pid" 2>/dev/null
    return 0
}

# --- replication role (durable, per-VM) --------------------------------------
# The pooler enables cross-host logical replication for this VM by writing one
# word onto the persistent data disk and restarting Postgres. That file is the
# only durable state involved, and it has to be, because the tuning file below
# is rewritten from scratch on EVERY boot: a wal_level set any other way would
# revert at the next stop/start, and for replication that means the slot
# survives while the WAL feeding it silently stops being logical — the worst
# possible failure, because nothing reports it until the replica is already
# behind. Regenerating the block from the marker means the running config
# always matches what the pooler last asked for, and removing the marker plus a
# restart is a complete, exact undo.
#
# Matched with `case`, never interpolated: a corrupt or hostile marker can only
# ever select one of the two known configurations.
REPL_ROLE=none
if [ -f "$WORKSPACE/heyvm-replication" ]; then
    read -r _rr < "$WORKSPACE/heyvm-replication" 2>/dev/null || _rr=""
    case "$_rr" in
        primary|replica) REPL_ROLE="$_rr" ;;
        *) echo "[init] WARNING: ignoring unrecognized $WORKSPACE/heyvm-replication" ;;
    esac
    unset _rr
fi

# Defaults reproduce the historical single-tenant configuration exactly, so a
# VM with no marker emits a byte-identical tuning file to before this existed.
wal_level_v=minimal
wal_senders_v=0
repl_slots_v=0
case "$REPL_ROLE" in
    primary)
        # `logical` is what a PUBLICATION needs. It costs more WAL volume than
        # `replica`, and both cost more than `minimal` — a permanent tax on
        # this VM's bulk-load I/O and disk high-water mark, paid for as long as
        # the pairing exists.
        wal_level_v=logical
        wal_senders_v=10
        repl_slots_v=10
        ;;
    replica)
        # A subscriber needs no WAL level of its own — it only applies changes
        # — so it keeps the cheap `minimal` profile. What it does need is slots
        # (max_replication_slots bounds replication ORIGINS on this side, not
        # senders) and apply/table-sync workers.
        repl_slots_v=8
        ;;
esac
echo "[init] replication role: $REPL_ROLE (wal_level=$wal_level_v)"

cat > "$PGDATA/heyvm-tuning.conf" <<EOF
# Generated by init.sh on every boot from live VM resources — do not edit
# (changes are overwritten; put manual overrides in postgresql.conf, which
# is read after this include). Sized for ${mem_mb}MB RAM, ${cpus} vCPU.
shared_buffers = ${shared_buffers_mb}MB
effective_cache_size = ${effective_cache_mb}MB
work_mem = ${work_mem_mb}MB
maintenance_work_mem = ${maint_mem_mb}MB
temp_buffers = ${temp_buffers_mb}MB

# Pinned from what this boot actually mounted, not from what initdb guessed
# when the cluster was born. This include is appended to the END of
# postgresql.conf, so it overrides the value initdb wrote there — which is how
# a cluster that baked sysv (or a restored one that baked posix) is healed
# instead of failing forever. See the /dev/shm mount near the top.
dynamic_shared_memory_type = ${DSM_TYPE}

# Concurrency ceiling the per-backend knobs above were sized against
# (${backend_budget_mb}MB of non-shared_buffers headroom / ${max_conns} connections =
# ${per_conn_mb}MB each). Raising this without re-deriving work_mem/temp_buffers
# re-opens the strict-overcommit failure it exists to bound.
max_connections = ${max_conns}
# The pooler's liveness probe connects as a superuser; these slots keep it
# answerable even when the app has taken every ordinary connection, so a
# saturated VM reports "too many clients" to the client rather than going dark
# to the pooler and being misread as dead.
superuser_reserved_connections = 5
max_wal_size = ${max_wal_mb}MB
temp_file_limit = ${temp_limit_mb}MB
max_parallel_workers = ${cpus}
max_parallel_workers_per_gather = ${gather_workers}
# Index builds are the one part of a snapshot/import that *can* use spare
# cores, but the stock cap is 2 regardless of VM size — so a large VM builds
# indexes on barely more than one core while the rest sit idle (the "under 2
# cores, but the box has 4" the user is seeing on the index-build phase). Let
# a build fan out to the same worker budget as a query.
max_parallel_maintenance_workers = ${gather_workers}

# Driven by the heyvm-replication marker on the data disk (see the REPL_ROLE
# block in init.sh). With no marker this is the historical single-tenant
# minimal WAL (+ compression - jsonb squeezes well), which cuts bulk-load I/O
# substantially; with one it is what a publication or a subscription needs.
wal_level = ${wal_level_v}
max_wal_senders = ${wal_senders_v}
wal_compression = lz4

# The pooler stop-kills this VM anyway, so commits already ride on WAL crash
# recovery; async commit trades <1s of confirmed-commit durability (never
# integrity) for a large ingest speedup — the Quickstore bargain. The pooler
# issues a CHECKPOINT before each idle stop, so the routine reap path loses
# nothing; only a genuine mid-flight crash can drop that sub-second window.
synchronous_commit = off

# Virtio SSD-backed storage: random reads cost ~sequential, deep readahead ok.
random_page_cost = 1.1
effective_io_concurrency = 200

# Datasets ≤1GB and short mixed queries: JIT compile overhead hurts more
# than it helps at this scale.
jit = off

# Reclaim sessions abandoned mid-transaction. A client that opens a
# transaction and then goes away (crashed importer, dropped socket the server
# hasn't noticed) holds its connection slot *and* every lock it took until the
# server times it out — which is how a handful of orphans turns into "too many
# clients already" plus lock waits on tables nothing is actively writing.
# Generous enough that no legitimate import trips it; this only ever fires on
# a session that is idle *inside* a transaction, never on a running query.
idle_in_transaction_session_timeout = 5min

# Reclaim sessions whose peer died without a FIN. The timeout above only fires
# on a session idle *inside* a transaction; a backend parked at "idle" between
# statements sits on its connection slot indefinitely, because the kernel never
# times out an idle established socket on its own. The pooler splices 1:1 and
# arms keepalive on its own legs, which covers a vanished client — but not the
# case where the *pooler side* is the half that disappears (host crash, network
# partition, a dropped iroh tunnel), where its FIN never arrives either. Then
# every one of those backends holds a max_connections slot and its per-backend
# memory budget until this VM is stopped.
#
# Probing from the server closes that: ~60s idle, then 3 probes 10s apart, so a
# dead peer is reaped in ~90s. Costs one packet a minute on a genuinely idle
# session and never touches a live one — the peer just ACKs.
tcp_keepalives_idle = 60
tcp_keepalives_interval = 10
tcp_keepalives_count = 3

# Abort a running query whose client has gone. Neither setting above helps a
# backend that is busy executing: Postgres only notices a closed socket when it
# next reads from or writes to it, so a long query whose client disconnected
# (gave up, timed out, was killed — or whose pooler-side splice ended) runs to
# completion, holding its locks, I/O and connection slot the whole time. A
# client that hung up on a 16-minute count(*) still cost the full 16 minutes.
# Every 10s while a query runs, the backend polls its socket (Linux POLLRDHUP;
# no network traffic) and cancels the query if the peer is gone.
client_connection_check_interval = 10s

# Lock waits and deadlocks here are almost always two client-side operations
# racing on the same table, and the deadlock report alone names only the two
# statements at the moment of detection. Logging the waits gives the blocked/
# blocking pairs leading up to it, which is what identifies the racing callers.
log_lock_waits = on

# Autovacuum. The earlier tuning here optimized one workload — a single bulk
# import followed by count/validation scans — where very aggressive thresholds
# "cost little" because nothing else was running. That assumption is wrong for
# the workload that actually breaks: a user creating snapshots (each a full
# CREATE TABLE + INSERT SELECT copy of a sheet) *while actively using the
# database*. Every fresh snapshot table crosses a 5%-insert threshold almost
# immediately, so a 15s naptime had autovacuum waking constantly, contending
# for the same virtio I/O the user's copies need, and fighting the snapshot's
# DDL for locks (the "canceling autovacuum" / "lock not available" storm).
#
# Retuned to yield to the active app rather than race it. ANALYZE stays
# relatively eager — it only samples, so it's cheap, and stale stats are what
# mis-plan the count queries — while VACUUM (the expensive, I/O-heavy, lock-
# taking part) triggers far less often. This trades a little table bloat for
# giving the foreground workload the I/O it was being starved of.
autovacuum_work_mem = ${autovac_mem_mb}MB
autovacuum_naptime = 60s
autovacuum_vacuum_scale_factor = 0.1
# The storm's main driver: insert-only tables (every snapshot copy) were being
# vacuumed after just 5% growth. Insert-vacuum only sets the visibility map /
# freezes; Postgres' own default (0.2) is plenty, and these tables are often
# short-lived anyway.
autovacuum_vacuum_insert_scale_factor = 0.2
autovacuum_analyze_scale_factor = 0.05

# Persist server logs under PGDATA (= the data disk), so crash forensics
# survive the reboot that follows a crash — stderr only reaches the serial
# console, and the VM's dmesg dies with each power-cycle. %a gives a
# seven-day ring of weekday files; truncate-on-rotation caps disk use.
logging_collector = on
log_filename = 'postgresql-%a.log'
log_rotation_age = 1d
log_rotation_size = 0
log_truncate_on_rotation = on
EOF
# Everything replication-specific is appended only when there IS a marker, so a
# VM without one emits a byte-identical tuning file to before this feature
# existed — Postgres' own defaults for these (max_replication_slots = 10,
# max_slot_wal_keep_size = -1) differ from the values below, and pinning them
# fleet-wide would be a silent behaviour change for every existing database.
if [ "$REPL_ROLE" != none ]; then
    cat >> "$PGDATA/heyvm-tuning.conf" <<EOF

# Replication (role: ${REPL_ROLE}). On a primary these budget the slots the
# subscribers create; on a replica, max_replication_slots bounds replication
# ORIGINS on this side rather than senders.
max_replication_slots = ${repl_slots_v}
# The disk-safety valve: an inactive slot is invalidated at this much retained
# WAL instead of filling the data disk, which would be a cluster-wide PANIC.
max_slot_wal_keep_size = ${slot_keep_mb}MB
EOF
fi
if [ "$REPL_ROLE" = replica ]; then
    # Subscriber-side workers. max_worker_processes must cover the apply
    # worker, one table-sync worker per in-flight table AND the parallel-query
    # budget set above — or CREATE SUBSCRIPTION succeeds and then never syncs
    # anything, with only "out of background worker slots" in the server log to
    # say why.
    cat >> "$PGDATA/heyvm-tuning.conf" <<EOF
max_logical_replication_workers = 4
max_sync_workers_per_subscription = 2
max_worker_processes = $((cpus + 12))
EOF
fi
chown postgres:postgres "$PGDATA/heyvm-tuning.conf"
# Include must precede nothing in particular — later lines in postgresql.conf
# (e.g. manual ALTER SYSTEM/edits) still win, since last setting read wins.
heal_line "$PGDATA/postgresql.conf" "include = 'heyvm-tuning.conf'" "include = 'heyvm-tuning.conf'"

# Recovery-critical source minima must win over ordinary VM sizing. Move this
# include to the end on every physical boot; never rewrite auto.conf, whose
# primary_conninfo/slot were generated by pg_basebackup -R.
if [ "$PHYSICAL_ACTIVE" = 1 ]; then
    sed -i "/^include = 'pg-fc-physical.conf'$/d" "$PGDATA/postgresql.conf"
    echo "include = 'pg-fc-physical.conf'" >> "$PGDATA/postgresql.conf"
fi

# Restore-time settings: the pooler's restore job writes fsync/full_page_writes
# off here for the load, then removes the file, reloads and checkpoints before
# the database is served. Last, so it wins over everything above for the
# duration of a load. On /run — a tmpfs — so a VM that reboots mid-restore
# always comes back with normal durability; absent, it is a no-op.
sed -i "\|^include_if_exists = '/run/pg-fc-restore.conf'$|d" "$PGDATA/postgresql.conf"
echo "include_if_exists = '/run/pg-fc-restore.conf'" >> "$PGDATA/postgresql.conf"

chown postgres:postgres "$PGDATA/postgresql.conf" "$PGDATA/pg_hba.conf" 2>/dev/null || true
sync

# Postgres opens its unix socket (and lock file) in /var/run/postgresql, which
# is a symlink to the /run tmpfs we mounted above — so the directory the package
# ships is gone and must be recreated each boot, owned by postgres.
mkdir -p /var/run/postgresql
chown postgres:postgres /var/run/postgresql

# Route Postgres's default temp-file directory (base/pgsql_tmp) at the tmpfs
# scratch, so spills never land on the persistent disk. The tmpfs is volatile,
# so this is recreated every boot; Postgres only ever writes throwaway spill
# files here and clears it on startup, so no data is at risk. Only act when the
# tmpfs actually mounted and the target is a plain dir / stale link / absent —
# never clobber anything unexpected. Falls back silently to on-disk temp files.
if mountpoint -q "$PGTMP" 2>/dev/null && [ -d "$PGDATA/base" ]; then
    TMPLINK="$PGDATA/base/pgsql_tmp"
    if [ -L "$TMPLINK" ] || [ -d "$TMPLINK" ] || [ ! -e "$TMPLINK" ]; then
        rm -rf "$TMPLINK"
        if ln -s "$PGTMP" "$TMPLINK"; then
            chown -h postgres:postgres "$TMPLINK"
            echo "[init] temp files -> tmpfs ($PGTMP)"
        fi
    fi
fi

# --- online filesystem growth (thin provisioning) ----------------------------
# The filesystem starts small (see the mkfs above) and must be grown before the
# database fills it. ext4 grows *online* — resize2fs on the mounted device from
# inside the guest, no VM restart, sub-second — so this watcher polls free space
# and doubles the filesystem (capped at the device size) whenever headroom drops
# below 1GB or 1/8 of the filesystem, whichever is larger. That headroom covers
# several seconds of worst-case bulk-load writes between 5s polls; if a burst
# outruns it anyway the damage is one query's disk-full error, and the next poll
# still grows the filesystem (WAL keeps 256MB+ of budget, so the PANIC path
# stays guarded). After each step the disk-derived Postgres knobs are recomputed
# and reloaded (both are SIGHUP-safe).
#
# The watcher never exits. The host can grow the device under a running guest
# (heyvmd's online resize: PATCH /drives, then resize2fs in the guest), so the
# device size is re-read every pass, and a filesystem that changed size without
# this loop growing it is retuned. Once the filesystem spans the device —
# immediately on legacy disks formatted before thin provisioning — it idles on
# a 60s cadence: one blockdev and one tune2fs -l a minute. If an online resize
# grows the device but not the filesystem, the normal growth path above takes
# over from the next pass.
if [ -b "$DATA_DEV" ] && mountpoint -q "$WORKSPACE" 2>/dev/null; then
    (
        set +e   # a transient df/tune2fs hiccup must not kill the watcher
        tuned_b=""
        spanned=0
        while :; do
            dev_b=$(blockdev --getsize64 "$DATA_DEV" 2>/dev/null)
            geom=$(tune2fs -l "$DATA_DEV" 2>/dev/null)
            bs=$(echo "$geom" | awk -F: '/^Block size:/ {gsub(/ /,"",$2); print $2}')
            blocks=$(echo "$geom" | awk -F: '/^Block count:/ {gsub(/ /,"",$2); print $2}')
            if [ -z "$dev_b" ] || [ -z "$bs" ] || [ -z "$blocks" ]; then
                sleep 60
                continue
            fi
            fs_b=$((blocks * bs))
            # Boot tuned for the first size seen. After that, a size this loop
            # did not produce means something else grew the filesystem.
            if [ -n "$tuned_b" ] && [ "$fs_b" -ne "$tuned_b" ]; then
                echo "[grow] filesystem is now $((fs_b / 1048576))MB (grown outside this watcher); retuning"
                retune_disk_knobs
            fi
            tuned_b=$fs_b
            if [ "$fs_b" -ge "$dev_b" ]; then
                if [ "$spanned" -eq 0 ]; then
                    echo "[grow] filesystem spans $DATA_DEV; idling until it changes"
                    spanned=1
                fi
                sleep 60
                continue
            fi
            spanned=0
            free_kb=$(df -Pk "$WORKSPACE" | awk 'NR==2 {print $4}')
            min_free_kb=$((fs_b / 1024 / 8))
            [ "$min_free_kb" -lt 1048576 ] && min_free_kb=1048576
            if [ -n "$free_kb" ] && [ "$free_kb" -lt "$min_free_kb" ]; then
                new_b=$((fs_b * 2))
                [ "$new_b" -gt "$dev_b" ] && new_b="$dev_b"
                echo "[grow] $WORKSPACE has ${free_kb}K free (< ${min_free_kb}K): growing filesystem $((fs_b / 1048576))MB -> $((new_b / 1048576))MB"
                if resize2fs "$DATA_DEV" $((new_b / bs)) >/dev/null 2>&1; then
                    retune_disk_knobs
                    # This loop's own step: already tuned, so the next pass
                    # must not read it as an outside grow.
                    tuned_b=$(((new_b / bs) * bs))
                else
                    echo "[grow] WARNING: resize2fs $DATA_DEV to $((new_b / 1048576))MB failed; retrying in 60s"
                    sleep 60
                fi
            fi
            sleep 5
        done
    ) &
fi

# --- guest clock --------------------------------------------------------------
# The guest reads the host's time once, at boot, and then free-runs on the raw
# TSC without the host's NTP corrections: a few ppm, or about half a second a
# day, so a VM that stays up for months ends up most of a minute off. Follow the
# host clock through the KVM PTP device instead. It needs no network or DNS,
# neither of which a guest can count on.
#
# chronyd slews and never steps (no `makestep`), so now() cannot run backwards
# under a live database. `port 0`/`cmdport 0` keep it off the network; chronyc
# still works over its unix socket. State lives on the /run tmpfs because the
# rootfs may be read-only.
if [ -c /dev/ptp0 ]; then
    (
        set +e
        while :; do
            chronyd -d 'refclock PHC /dev/ptp0 poll 3' 'port 0' 'cmdport 0' \
                >/run/chronyd.log 2>&1
            echo "[init] WARNING: chronyd exited (rc=$?); restarting in 60s"
            sleep 60
        done
    ) &
else
    echo "[init] WARNING: no /dev/ptp0; the guest clock will drift from the host"
fi

echo "[init] starting postgres"
# Run Postgres as a background child rather than `exec`-ing it as PID 1. The
# heyvm daemon drives an exec channel over the serial console (ttyS0): it writes
# `echo START; (cmd); echo END $?` to the console and waits for a *shell* to run
# it. It uses this for lifecycle ops like /etc/hosts injection. If Postgres owns
# the console (exec postgres), nothing services that channel, so every daemon
# exec blocks ~30s then fails over to SSH (also absent) — adding tens of seconds
# to each VM create, and worse as sibling VMs multiply. Keeping a shell on the
# console (below) makes creates fast.
#
# Trade-off: Postgres no longer receives the VM's SIGTERM directly. That's fine
# here — Postgres is crash-safe (WAL replay on next boot) and the data dir is
# currently ephemeral. If clean shutdown matters later, trap TERM in this shell
# and forward it to $PG_PID.
# OOM-killer insurance (matters if the strict-overcommit setup above was
# skipped or still trips): shield the postmaster at -900 so the killer never
# takes out the whole cluster. The score must be lowered *before* dropping
# root (unprivileged processes can only raise it), and children inherit it —
# PG_OOM_ADJUST_FILE is Postgres' built-in reset: the postmaster writes 0 into
# each backend's oom_score_adj at fork, so a runaway backend dies before the
# postmaster (a backend kill is a recoverable restart; losing PID-postmaster
# means our pooler-side power-cycle).
export PG_OOM_ADJUST_FILE=/proc/self/oom_score_adj
export PG_OOM_ADJUST_VALUE=0
# Startup stdout/stderr go to a per-boot file (truncated each launch), not the
# console: everything Postgres says BEFORE its logging collector takes over —
# most importantly instant-death diagnostics like "database files are
# incompatible with server" — used to vanish into ttyS0, leaving a VM whose
# server log went stale days ago and no way to see why this boot produced no
# listener. The pooler's boot-evidence probe reads this file.
sh -c "echo -900 > /proc/self/oom_score_adj 2>/dev/null || true; exec gosu postgres postgres -D '$PGDATA'" \
    >"$WORKSPACE/pg-startup.log" 2>&1 &

# heyvm's `wait_for_ready` scans the serial console for this exact marker and
# times out (panicking the create) if it never appears. Postgres binds 5432
# within ~1s and the pooler retries `SELECT 1` (wait_pg_ready), so emitting it
# now (rather than after Postgres is fully up) is safe.
echo "HEYVM_READY"

# Hand PID 1 to a shell on the serial console so the daemon's exec channel works
# (see above) and PID 1 stays alive for the VM's lifetime. Firecracker keeps the
# console open, so this never sees EOF while the VM runs.
exec /bin/sh

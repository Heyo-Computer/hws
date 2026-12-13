#!/bin/sh
# Reuse the daemon's saved, environment-composed command and bounded log writer.
# Never reboot, regenerate a command from a newer spec, or touch VM storage.
set -eu
runtime_dir="${HOME:-/tmp}/.heyo/bounded-logs"
[ -r "$runtime_dir/command.sh" ] && [ -r "$runtime_dir/writer.sh" ] || {
  echo 'managed workload launcher unavailable' >&2
  exit 78
}
command -v flock >/dev/null && command -v pgrep >/dev/null || exit 78
exec 9>"$runtime_dir/recovery.lock"
flock -n 9 || exit 75
# A live writer may still own children even after the main process exited.
# Refuse rather than launching a second copy beside them.
if pgrep -f "^sh $runtime_dir/writer[.]sh$" >/dev/null; then
  echo 'managed workload writer is still running' >&2
  exit 75
fi
if [ -r /tmp/heyo-start.pid ]; then
  read -r pid started < /tmp/heyo-start.pid || exit 78
  case "$pid:$started" in *[!0-9:]*|:*|*:) exit 78;; esac
  actual=$(sed 's/.*) //' "/proc/$pid/stat" 2>/dev/null | awk '{print $20}')
  if [ "$actual" = "$started" ]; then
    echo 'managed workload is still running' >&2
    exit 75
  fi
fi
# The writer inherits the lock, including across a lost exec response. It
# appends to the existing bounded logs and records the new workload identity.
nohup sh "$runtime_dir/writer.sh" </dev/null >/dev/null 2>&1 &
echo 'managed workload relaunched'

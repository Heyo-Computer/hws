#!/bin/sh
# Exercise the same single-port contract as a managed collector, in the disposable build VM.
set -eu
python3 -B "$(dirname "$0")/test-log-probe.py"
dir=$(mktemp -d)
export APP_OBS_DATA_DIR="$dir" APP_OBS_API_ADDR=127.0.0.1:19600 APP_OBS_INGEST_ADDR=127.0.0.1:19600
export APP_OBS_SYSLOG_ADDR=127.0.0.1:0 APP_OBS_API_TOKEN=test-read APP_OBS_INGEST_TOKEN=test-write
export APP_OBS_REQUIRE_INSTALL=0 APP_LB_URL=http://127.0.0.1:1
export APP_OBS_FLUSH_SECS=3600
"$1" >"$dir/server.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true; rm -rf "$dir"' EXIT
url=http://$APP_OBS_API_ADDR
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 "$url/healthz" >/dev/null
post() {
    curl -sS -o "$dir/reply" -w '%{http_code}' -H "Authorization: Bearer $1" -H 'Content-Type: application/json' \
        -d '{"deployment":"static-site","records":[{"source":"access","message":"GET / 200","trace_id":"0123456789abcdef0123456789abcdef","fields":{"span_id":"fedcba9876543210","request_id":"restart"}}]}' "$url/ingest"
}
test "$(post test-read)" = 401
test "$(post test-write)" = 202
grep -q '"accepted":1' "$dir/reply"
kill -KILL "$pid"
wait "$pid" || test "$?" = 137
test -s "$dir"/.hmonitor-*.wal
test -z "$(find "$dir" -name '*.parquet' -print -quit)"
APP_OBS_FLUSH_SECS=1 "$1" >>"$dir/server.log" 2>&1 &
pid=$!
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 "$url/healthz" >/dev/null
curl -fsS -H "Authorization: Bearer $APP_OBS_API_TOKEN" "$url/api/deployments/static-site/logs?window=15m&limit=10" >"$dir/recovered"
python3 - "$dir/recovered" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    row, = json.load(f)["rows"]
assert row["message"] == "GET / 200" and row["request_id"] == "restart", row
assert row["trace_id"] == "0123456789abcdef0123456789abcdef" and row["span_id"] == "fedcba9876543210", row
PY
test "$(curl -sS -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer test-write' "$url/stats")" = 401
curl -fsS -H 'Authorization: Bearer test-read' "$url/stats" >/dev/null
python3 "$(dirname "$0")/log-probe.py" "$url" --timeout 30
curl -fsS -H "Authorization: Bearer $APP_OBS_API_TOKEN" "$url/stats" >"$dir/stats"
python3 - "$dir/stats" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    sources = json.load(f)["log_sources"]
probe, = [s for s in sources if s["target"]["deployment"] == "_hmonitor"]
assert probe["status"] == probe["persistence_status"] == "fresh", probe
assert probe["accepted"] == probe["persisted"] == 1 and probe["persist_failed"] == 0, probe
PY

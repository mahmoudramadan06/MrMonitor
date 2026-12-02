#!/usr/bin/env bash
# Local verification gate: runs the same checks as the Linux CI job on this machine, writes a
# stamped result file and exits non-zero on the first failure. It stands in for CI only for the
# Linux checks. It cannot prove anything on real Windows (that stays with the windows-agent job).
# Usage: scripts/verify_local.sh            (result: logs/verify-<sha>.txt)
#        VL_PART=1 or VL_PART=2 runs half of it (tests+e2e, or chaos+load) for tools with a short time limit.
set -u
cd "$(dirname "$0")/.."
mkdir -p logs
SHA=$(git rev-parse --short HEAD)
PART="${VL_PART:-all}"
OUT="logs/verify-$SHA.txt"
[ "$PART" = 2 ] && OUT="logs/verify-$SHA-part2.txt"
[ "$PART" = 1 ] && OUT="logs/verify-$SHA-part1.txt"
DIRTY=$(git status --porcelain | grep -v '^?? logs/' | wc -l)
: > "$OUT"
PORTS_PIDS=()
cleanup() { for p in "${PORTS_PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done; }
trap cleanup EXIT
step() { echo "== $1" | tee -a "$OUT"; }
fail() { echo "FAIL: $1" | tee -a "$OUT"; echo "RESULT: FAIL ($SHA)" | tee -a "$OUT"; exit 1; }
run() { local name="$1"; shift; step "$name"; if "$@" >> "$OUT" 2>&1; then echo "ok" | tee -a "$OUT"; else fail "$name"; fi; }
start_server() {  # dir port
  rm -rf "$1"; mkdir -p "$1"
  MRM_DATA_DIR="$1" python3 -m uvicorn server.main:app --host 127.0.0.1 --port "$2" > "$1.log" 2>&1 &
  PORTS_PIDS+=($!)
  for i in $(seq 60); do curl -sf "http://127.0.0.1:$2/healthz" > /dev/null && return 0; sleep 0.5; done
  fail "server on $2 did not start"
}
echo "commit $SHA, uncommitted changes: $DIRTY, $(date -u +%FT%TZ)" | tee -a "$OUT"
if [ "$PART" != 2 ]; then
run "unit tests" python3 -m pytest -q tests
run "TLS + pinning end to end" python3 scripts/e2e_tls.py
run "USB copy end to end" python3 scripts/e2e_usb_copy.py
run "Telegram PIN end to end" python3 scripts/e2e_bot_pin.py
run "detection kit" python3 scripts/detection_kit.py
fi
if [ "$PART" != 1 ]; then
start_server /tmp/vl-chaos 8241
run "chaos" python3 scripts/chaos.py http://127.0.0.1:8241
start_server /tmp/vl-load 8295
run "load with replay" env SIM_REPLAY=300 python3 scripts/simulate_agents.py --agents 200 --duration 30 --server http://127.0.0.1:8295
for i in $(seq 60); do curl -sf http://127.0.0.1:8295/healthz | grep -q '"queue_depth":0,' && break; sleep 1; done
python3 scripts/simulate_agents.py --agents 200 --duration 30 --server http://127.0.0.1:8295 >> "$OUT" 2>&1 &
SIM=$!
sleep 12
run "API latency under load" python3 scripts/api_under_load.py --server http://127.0.0.1:8295 --seconds 12 --limit-ms 3000
wait $SIM || fail "second simulator run"
fi
echo "RESULT: PASS ($SHA, uncommitted changes: $DIRTY). Linux checks only; not a Windows result." | tee -a "$OUT"

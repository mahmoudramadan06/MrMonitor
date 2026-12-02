#!/usr/bin/env bash
# Proves the offline buffer: kill the server, keep the agent running, restart, verify replay.
set -u
cd "$(dirname "$0")/.."
PORT=8092; BASE="http://127.0.0.1:$PORT"
rm -rf data/monitor.db* data/keys /tmp/agent-off
mkdir -p logs
python3 -m uvicorn server.main:app --host 127.0.0.1 --port $PORT > logs/off-server1.log 2>&1 &
S=$!
for i in $(seq 1 30); do curl -sf $BASE/healthz >/dev/null && break; sleep 0.5; done
T=$(curl -s -X POST $BASE/api/v1/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"ChangeMe!2026"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
C=$(curl -s -X POST $BASE/api/v1/enrollment-codes -H "Authorization: Bearer $T" -H 'Content-Type: application/json' -d '{"type":"user","group":"Finance"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["code"])')
python3 -m agent --data-dir /tmp/agent-off enroll --server-url $BASE --code "$C" > logs/off-enroll.log 2>&1
python3 -m agent --data-dir /tmp/agent-off run > logs/off-agent.log 2>&1 &
A=$!
sleep 12
BEFORE=$(curl -s "$BASE/api/v1/devices" -H "Authorization: Bearer $T" | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d["devices"][0]["last_seen"])')
echo "last_seen before outage: $BEFORE"
echo "--- killing server (20 s outage) ---"
kill -9 $S 2>/dev/null; sleep 20
python3 -m agent --data-dir /tmp/agent-off status | python3 -c 'import json,sys;d=json.load(sys.stdin);print("agent buffered while server down:", d["buffered_messages"], "messages,", d["buffer_bytes"], "bytes")'
python3 -m uvicorn server.main:app --host 127.0.0.1 --port $PORT > logs/off-server2.log 2>&1 &
S2=$!
for i in $(seq 1 30); do curl -sf $BASE/healthz >/dev/null && break; sleep 0.5; done
# poll the buffer until it drains (replay may back off) - up to 90 s
for i in $(seq 1 18); do
  B=$(python3 -m agent --data-dir /tmp/agent-off status | python3 -c 'import json,sys;print(json.load(sys.stdin)["buffered_messages"])')
  echo "  t+$((i*5))s buffered=$B"
  [ "$B" = "0" ] && break
  sleep 5
done
T=$(curl -s -X POST $BASE/api/v1/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"ChangeMe!2026"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
echo "--- after reconnect ---"
python3 -m agent --data-dir /tmp/agent-off status | python3 -c 'import json,sys;d=json.load(sys.stdin);print("buffer after replay:", d["buffered_messages"], "messages")'
curl -s "$BASE/api/v1/devices" -H "Authorization: Bearer $T" | python3 -c 'import json,sys;d=json.load(sys.stdin);print("devices:",[(x["display_name"],x["status"]) for x in d["devices"]])'
DEV=$(curl -s "$BASE/api/v1/devices" -H "Authorization: Bearer $T" | python3 -c 'import json,sys;print(json.load(sys.stdin)["devices"][0]["id"])')
curl -s "$BASE/api/v1/devices/$DEV/history?minutes=5" -H "Authorization: Bearer $T" | python3 -c '
import json,sys
d=json.load(sys.stdin); pts=d["points"]
print("history points:", len(pts))
print("first:", pts[0]["t"] if pts else None, "last:", pts[-1]["t"] if pts else None)
'
echo "--- agent log: reconnect/replay ---"; grep -E "reconnect|replaying|connected" logs/off-agent.log | tail -6
kill $A $S2 2>/dev/null

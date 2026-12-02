#!/usr/bin/env bash
# End-to-end smoke test: server + two real agents (linux adapter) + dashboard screenshots.
set -u
cd "$(dirname "$0")/.."
PORT=${PORT:-8090}
BASE="http://127.0.0.1:$PORT"
rm -rf data/monitor.db data/monitor.db-wal data/monitor.db-shm data/keys 2>/dev/null
mkdir -p logs data /downloads/sme
python3 -m uvicorn server.main:app --host 127.0.0.1 --port "$PORT" > logs/server.log 2>&1 &
SERVER_PID=$!
for i in $(seq 1 30); do curl -sf "$BASE/healthz" >/dev/null && break; sleep 0.5; done
echo "== healthz =="; curl -s "$BASE/healthz"; echo

TOKEN=$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"ChangeMe!2026"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
echo "== login ok (token len ${#TOKEN}) =="

CODE_SRV=$(curl -s -X POST "$BASE/api/v1/enrollment-codes" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"type":"server","group":"Core Servers"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["code"])')
CODE_USR=$(curl -s -X POST "$BASE/api/v1/enrollment-codes" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"type":"user","group":"Finance"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["code"])')
echo "== codes: $CODE_SRV / $CODE_USR =="

rm -rf /tmp/agent-srv /tmp/agent-usr
python3 -m agent --data-dir /tmp/agent-srv enroll --server-url "$BASE" --code "$CODE_SRV" > logs/agent-srv-enroll.log 2>&1
python3 -m agent --data-dir /tmp/agent-usr enroll --server-url "$BASE" --code "$CODE_USR" > logs/agent-usr-enroll.log 2>&1
echo "== enrolled =="; cat logs/agent-srv-enroll.log logs/agent-usr-enroll.log

python3 -m agent --data-dir /tmp/agent-srv run > logs/agent-srv.log 2>&1 &
A1=$!
python3 -m agent --data-dir /tmp/agent-usr run > logs/agent-usr.log 2>&1 &
A2=$!
sleep 14

echo "== devices =="
curl -s "$BASE/api/v1/devices" -H "Authorization: Bearer $TOKEN" | python3 -c '
import json,sys
d=json.load(sys.stdin)
for dev in d["devices"]:
    cpu=(dev["metrics"].get("cpu") or {}).get("data") or {}
    print(dev["display_name"], dev["type"], dev["status"], "cpu=",cpu.get("percent"), "connected=",dev["connected"])
'
DEV=$(curl -s "$BASE/api/v1/devices" -H "Authorization: Bearer $TOKEN" | python3 -c 'import json,sys;print(json.load(sys.stdin)["devices"][0]["id"])')
echo "== ping =="; curl -s -X POST "$BASE/api/v1/devices/$DEV/ping" -H "Authorization: Bearer $TOKEN"; echo
echo "== command: agent.refresh =="
curl -s -X POST "$BASE/api/v1/devices/$DEV/commands" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"type":"agent.refresh","params":{}}'; echo
sleep 3
echo "== command status =="
curl -s "$BASE/api/v1/devices/$DEV/commands" -H "Authorization: Bearer $TOKEN" | python3 -c 'import json,sys;[print(c["type"],c["status"],c["result"]) for c in json.load(sys.stdin)["commands"]]'
echo "== history points =="
curl -s "$BASE/api/v1/devices/$DEV/history?minutes=15" -H "Authorization: Bearer $TOKEN" | python3 -c 'import json,sys;d=json.load(sys.stdin);print(len(d["points"]),"points; last:",d["points"][-1] if d["points"] else None)'

echo "== screenshots =="
google-chrome --headless=new --disable-gpu --no-sandbox --hide-scrollbars --window-size=1600,1000 \
  --virtual-time-budget=9000 --screenshot=/downloads/sme/overview.png "$BASE/?token=$TOKEN#/overview" >/dev/null 2>&1
google-chrome --headless=new --disable-gpu --no-sandbox --hide-scrollbars --window-size=1600,1000 \
  --virtual-time-budget=9000 --screenshot=/downloads/sme/device.png "$BASE/?token=$TOKEN#/device/$DEV" >/dev/null 2>&1
google-chrome --headless=new --disable-gpu --no-sandbox --hide-scrollbars --window-size=1600,1000 \
  --virtual-time-budget=9000 --screenshot=/downloads/sme/servers.png "$BASE/?token=$TOKEN#/servers" >/dev/null 2>&1
ls -l /downloads/sme/

kill $A1 $A2 $SERVER_PID 2>/dev/null
sleep 1
echo "== agent log tail =="; tail -3 logs/agent-srv.log
echo "== server log tail =="; tail -5 logs/server.log

#!/usr/bin/env bash
# kill -9 the server mid-run 3x; agent must reconnect and deliver buffered data with no gaps/dupes.
set -u; cd "$(dirname "$0")/.."
P=8092; B=http://127.0.0.1:$P; export MRM_DATA_DIR=/tmp/ck-data; rm -rf $MRM_DATA_DIR /tmp/ck-agent
start(){ python3 -m uvicorn server.main:app --host 127.0.0.1 --port $P >> /tmp/ck-server.log 2>&1 & SP=$!; for i in $(seq 40); do curl -sf $B/healthz >/dev/null && return; sleep .5; done; }
start
T=$(curl -s -X POST $B/api/v1/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"ChangeMe!2026"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
C=$(curl -s -X POST $B/api/v1/enrollment-codes -H "Authorization: Bearer $T" -H 'Content-Type: application/json' -d '{"type":"server","group":"k"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["code"])')
python3 -m agent --data-dir /tmp/ck-agent enroll --server-url $B --code $C >/dev/null 2>&1
python3 -m agent --data-dir /tmp/ck-agent run > /tmp/ck-agent.log 2>&1 & AP=$!
sleep 12
for n in 1 2 3; do kill -9 $SP; sleep 15; start; sleep 14; echo "restart $n: healthz=$(curl -s $B/healthz | head -c 60)"; done
T=$(curl -s -X POST $B/api/v1/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"ChangeMe!2026"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
D=$(curl -s $B/api/v1/devices -H "Authorization: Bearer $T" | python3 -c 'import json,sys;d=json.load(sys.stdin)["devices"][0];print(d["id"],d["status"],d["connected"])')
echo "device: $D"
ID=${D%% *}
curl -s "$B/api/v1/devices/$ID/history?metric=cpu&hours=1" -H "Authorization: Bearer $T" | python3 -c '
import json,sys
d=json.load(sys.stdin);print({k:(len(v) if isinstance(v,list) else v) for k,v in d.items()})'
grep -c Traceback /tmp/ck-agent.log /tmp/ck-server.log
kill $AP $SP 2>/dev/null

"""Chaos / abuse test. Run against a live server: python scripts/chaos.py http://127.0.0.1:8091
Prints every finding as BREAK <what>; exit code 1 if anything broke."""
import json, random, string, sys, threading, time, urllib.request, urllib.error
BASE = sys.argv[1].rstrip("/")
API = BASE + "/api/v1"
breaks = []
def brk(m): breaks.append(m); print("BREAK", m, flush=True)

def req(method, path, body=None, token=None, raw=None, headers=None, timeout=15):
    h = {"Content-Type": "application/json"}
    if token: h["Authorization"] = "Bearer " + token
    if headers: h.update(headers)
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(API + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as x: return x.status, x.read()
    except urllib.error.HTTPError as e: return e.code, e.read()
    except Exception as e: return -1, repr(e).encode()

s, b = req("POST", "/auth/login", {"username": "admin", "password": "ChangeMe!2026"})
if s != 200: print("login failed", s, b); sys.exit(2)
T = json.loads(b)["token"]
s, b = req("POST", "/enrollment-codes", {"type": "server", "group": "chaos"}, T)
code = json.loads(b)["code"]
s, b = req("POST", "/agent/enroll", {"code": code, "hostname": "chaos-1"})
dev = json.loads(b); DT = dev["device_token"]

junk = [None, True, -1, 10**30, 1e308, "", "A"*100000, "\x00\x01", "' OR 1=1--", "../../etc/passwd",
        "<script>alert(1)</script>", [], {}, [[]], {"a": {"b": {"c": [1]*1000}}}, "\ud800".encode("utf-8","surrogatepass").decode("latin1")]
ro = ["/overview", "/devices", "/alerts", "/audit", "/users", "/settings/thresholds", "/enrollment-codes",
      "/devices/x", "/devices/../../etc", "/devices/%00", "/devices/" + "a"*5000, "/alerts?limit=-5", "/alerts?limit=99999999",
      "/audit?limit=abc", "/devices/x/history?hours=-1", "/devices/x/history?hours=1e9", "/devices/x/events?limit=-1"]
# 1. 5xx on GET fuzz
for p in ro:
    s, b = req("GET", p, token=T)
    if s >= 500 or s == -1: brk(f"GET {p[:60]} -> {s} {b[:80]!r}")
for p in ["/overview", "/devices", "/users", "/audit", "/settings/thresholds"]:
    s, _ = req("GET", p)
    if s not in (401, 403): brk(f"unauth GET {p} -> {s}")
    s, _ = req("GET", p, token="garbage.token.here")
    if s not in (401, 403): brk(f"bad jwt GET {p} -> {s}")
# 2. body fuzz on writers
writers = [("POST", "/auth/login"), ("POST", "/agent/enroll"), ("POST", "/enrollment-codes"), ("PUT", "/settings/thresholds"),
           ("POST", "/users"), ("POST", "/devices/" + dev["device_id"] + "/commands"), ("POST", "/agent/ingest"),
           ("POST", "/auth/change-password"), ("POST", "/devices/" + dev["device_id"] + "/maintenance"), ("POST", "/ping-all")]
for m, p in writers:
    tok = DT if p == "/agent/ingest" else T
    for j in junk:
        for body in (j, {"username": j, "password": j, "code": j, "hostname": j, "type": j, "group": j, "messages": j,
                         "command": j, "params": j, "role": j, "key": j, "value": j, "minutes": j}):
            s, b = req(m, p, body, tok if p != "/auth/login" else None)
            if s >= 500: brk(f"{m} {p} junk {str(body)[:40]!r} -> {s}")
    for raw in (b"{", b"\xff\xfe\x00", b"[" * 10000, b"null", b"", b'{"a":' + b"1" * 100000 + b"}"):
        s, b = req(m, p, raw=raw, token=tok if p != "/auth/login" else None)
        if s >= 500 or s == -1: brk(f"{m} {p} rawbody {raw[:20]!r} -> {s}")
# 3. huge payloads
s, b = req("POST", "/agent/ingest", raw=b'{"messages":[' + b",".join([b'{"a":1}'] * 600) + b"]}", token=DT)
if s != 413: brk(f"ingest 600 msgs -> {s} (want 413)")
t0 = time.time(); s, b = req("POST", "/agent/ingest", raw=b'{"messages":["' + b"A" * (30 * 1024 * 1024) + b'"]}', token=DT, timeout=60)
if s in (200,) or s >= 500 or s == -1: brk(f"30MB ingest -> {s} in {time.time()-t0:.1f}s")
# 4. concurrent load
res = {"ok": 0, "bad": 0, "lat": []}; lk = threading.Lock()
def worker(n):
    for _ in range(n):
        p = random.choice(["/overview", "/devices", "/alerts", "/devices/" + dev["device_id"]])
        t = time.time(); s, _ = req("GET", p, token=T)
        with lk:
            res["lat"].append(time.time() - t)
            if s == 200: res["ok"] += 1
            else: res["bad"] += 1
ths = [threading.Thread(target=worker, args=(40,)) for _ in range(40)]
t0 = time.time(); [t.start() for t in ths]; [t.join() for t in ths]
lat = sorted(res["lat"]); print(f"load: {res['ok']} ok {res['bad']} bad in {time.time()-t0:.1f}s p50={lat[len(lat)//2]:.2f} p99={lat[int(len(lat)*.99)]:.2f}")
if res["bad"]: brk(f"concurrent load: {res['bad']} non-200")
# 5. race: one enrollment code used by 20 threads
s, b = req("POST", "/enrollment-codes", {"type": "user", "group": "race"}, T); rc = json.loads(b)["code"]
out = []
def en():
    s, _ = req("POST", "/agent/enroll", {"code": rc, "hostname": "race"}); out.append(s)
ths = [threading.Thread(target=en) for _ in range(20)]; [t.start() for t in ths]; [t.join() for t in ths]
if out.count(201) != 1: brk(f"enroll race: {out.count(201)} successes of 20 (want 1): {sorted(set(out))}")
# 6. duplicate / replay / skewed-clock envelopes
for skew in (-10**9, 10**9, 0):
    env = {"v": 1, "id": "chaos-%d-%d" % (skew, time.time()), "ts": time.time() + skew, "type": "heartbeat", "data": {}}
    s, b = req("POST", "/agent/ingest", {"messages": [env, env]}, DT)
    if s != 200: brk(f"skew {skew} ingest -> {s} {b[:100]!r}")
# 6b. Phase 9 endpoints: hostile input must give 4xx, never 5xx or a hang
hostile = ["'; DROP TABLE devices;--", "%" * 500, "_" * 500, "\x00", "a" * 5000, "\u202e<script>", "{{7*7}}"]
for v in hostile:
    for key in ("software", "publisher", "process", "service", "os_contains", "group"):
        t0 = time.time()
        s, b = req("POST", "/fleet-search", {key: v}, T)
        if s >= 500 or time.time() - t0 > 5: brk(f"fleet-search {key}={v[:12]!r} -> {s} in {time.time()-t0:.1f}s")
for body in ({"port": -1}, {"port": "x"}, {"device_type": "evil"}, [], "x", {"software": None}):
    s, b = req("POST", "/fleet-search", body, T)
    if s >= 500: brk(f"fleet-search bad body {body!r} -> {s}")
for q in ("start=nope", "end=2999-01-01T00:00:00Z&start=1000-01-01T00:00:00Z", "limit=999999", "kinds=%00"):
    s, b = req("GET", "/devices/x/timeline?" + q, token=T)
    if s >= 500: brk(f"timeline {q} -> {s}")
s, b = req("GET", "/alerts/99999999999999999999/incident", token=T)
if s >= 500: brk(f"incident huge id -> {s}")
for i in range(60):
    s, _ = req("POST", "/saved-searches", {"name": "n%d" % i, "filter": {"software": "x"}}, T)
if s != 409: brk(f"saved-search limit not enforced (last status {s})")
s, _ = req("POST", "/fleet-search/export.csv", {"software": "x"}, None)
if s not in (401, 403): brk(f"csv export without a token -> {s}")
# 7. login brute force limiter
codes = [req("POST", "/auth/login", {"username": "admin", "password": "x%d" % i})[0] for i in range(15)]
if 429 not in codes: brk(f"no rate limit in 15 bad logins: {sorted(set(codes))}")
s, _ = req("GET", "/overview", token=T)
print("server alive after:", s)
print("TOTAL BREAKS", len(breaks)); sys.exit(1 if breaks else 0)

"""Load and soak proof: enroll N simulated agents, keep their WebSocket sessions alive with
varied behaviour, and check what the server actually recorded.

Spec §16 asks for "an agent simulator that spawns 200 to 300 fake agents with varied
behaviour (flapping, slow, offline, bursts) for load and soak tests". This is that harness.

Short load run (what CI does):

    python3 scripts/simulate_agents.py --agents 200 --duration 25 --server http://127.0.0.1:8095

Soak run (hours, sampling the server as it goes):

    python3 scripts/simulate_agents.py --agents 250 --soak-hours 72 \
        --server-pid <pid> --db-path data/monitor.db --soak-csv logs/soak.csv

The exit code is the verdict: 0 only when the server's own numbers agree with the run
(agents online, nothing dropped, history written for the agents that should have written it).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import sys
import time
import uuid
from datetime import datetime, timezone

import httpx
import websockets

AGENT_VERSION = "0.1.0"

# Behaviour mix, by index. Percentages add up to 100 and are applied per agent so a run of
# any size has the same shape.
BEHAVIOURS = [
    ("normal", 70),
    ("slow", 10),       # heartbeats every 4 intervals instead of 1
    ("flapping", 10),   # drops the socket every ~10 s and reconnects
    ("offline", 5),     # says hello once, then goes silent for the rest of the run
    ("burst", 5),       # sends a 20-message burst every 30 s on top of the normal cadence
]


def behaviour_for(i: int, total: int) -> str:
    pos = (i * 100) // max(total, 1)
    edge = 0
    for name, pct in BEHAVIOURS:
        edge += pct
        if pos < edge:
            return name
    return "normal"


def expected_online(agents: list["SimAgent"], window_s: float = 15.0) -> int:
    """Agents the server should still show as online when the run ends.

    "Online" means the server saw a heartbeat within its online window, so this is derived
    from when each agent last sent, not from its behaviour label: a slow agent whose last
    heartbeat is older than the window is honestly offline, and an offline-behaviour agent
    never sends again at all."""
    end = max((a.last_send for a in agents if a.last_send), default=0)
    return sum(1 for a in agents if a.last_send and end - a.last_send <= window_s)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def metric(status="ok", data=None, reason=None):
    return {"status": status, "data": data, "reason": reason, "collected_at": now_iso()}


def heartbeat_payload(i: int) -> dict:
    return {
        "metrics": {
            "cpu": metric(data={"percent": round(5 + (i % 40) * 0.9, 1), "count": 8}),
            "memory": metric(data={"total": 8589934592, "used": 3221225472,
                                   "available": 5368709120, "percent": 37.5}),
            "swap": metric(data={"total": 2147483648, "used": 0, "percent": 0.0}),
            "disk": metric(data={"volumes": [{"mount": "C:\\", "total": 160000000000,
                                              "used": 96000000000, "percent": 60.0}]}),
            "disk_io": metric(data={"read_bps": 1048576, "write_bps": 524288}),
            "network": metric(data={"rx_bps": 20480, "tx_bps": 10240, "interfaces": 2}),
            "uptime": metric(data={"seconds": 86400 + i}),
            "users": metric(data={"logged_in": ["sim"]}),
            "top_processes": metric(status="unsupported", reason="simulated agent"),
        },
        "agent": {"version": AGENT_VERSION, "uptime_s": 3600, "queue_size": 0,
                  "buffer_bytes": 0, "collector_errors": {}},
    }


class SimAgent:
    def __init__(self, i: int, base: str, device_id: str, token: str, behaviour: str):
        self.i = i
        self.base = base
        self.device_id = device_id
        self.token = token
        self.behaviour = behaviour
        self.boot_id = str(uuid.uuid4())
        self.seq = 0
        self.sent = 0
        self.last_send = 0.0
        self.connected = False
        self.reconnects = 0
        self.errors: list[str] = []

    def envelope(self, msg_type: str, payload: dict) -> str:
        self.seq += 1
        self.last_send = time.time()
        return json.dumps({
            "protocol_version": 1,
            "device_id": self.device_id,
            "boot_id": self.boot_id,
            "seq": self.seq,
            "agent_ts": now_iso(),
            "type": msg_type,
            "payload": payload,
        })

    @property
    def ws_url(self) -> str:
        return (self.base.replace("https://", "wss://").replace("http://", "ws://")
                + "/ws/agent")

    async def _hello(self, ws) -> None:
        await ws.send(self.envelope("hello", {
            "agent_version": AGENT_VERSION,
            "hostname": f"SIM-{self.i:03d}",
            "os": "windows", "os_version": "2025Server", "arch": "AMD64",
            "hw_fingerprint": f"sha256:sim{self.i:03d}",
            "ip_addresses": [f"10.90.{self.i // 250}.{self.i % 250 + 1}"],
            "capabilities": ["process.kill", "service.control"],
            "buffer": {"pending": 0, "bytes": 0},
        }))
        self.sent += 1
        try:
            await asyncio.wait_for(ws.recv(), timeout=10)  # welcome
        except asyncio.TimeoutError:
            self.errors.append("no_welcome")

    async def run(self, duration: float, interval: float) -> None:
        headers = {"Authorization": f"Bearer {self.token}"}
        deadline = time.time() + duration
        # flapping agents reconnect until the run ends; everyone else connects once
        while time.time() < deadline:
            try:
                async with websockets.connect(self.ws_url, additional_headers=headers,
                                              open_timeout=20, ping_interval=20,
                                              ping_timeout=20, max_queue=256) as ws:
                    self.connected = True
                    await self._hello(ws)
                    if self.behaviour == "offline":
                        await asyncio.sleep(max(0.0, deadline - time.time()))
                        break
                    session_end = deadline
                    if self.behaviour == "flapping":
                        session_end = min(deadline, time.time() + 10)
                    await self._heartbeats(ws, interval, session_end)
            except Exception as exc:  # noqa: BLE001
                self.errors.append(f"{type(exc).__name__}: {exc}")
            finally:
                self.connected = False
            if self.behaviour != "flapping" or time.time() >= deadline:
                break
            self.reconnects += 1
            await asyncio.sleep(2)

    async def _heartbeats(self, ws, interval: float, until: float) -> None:
        if self.behaviour == "slow":
            interval = interval * 4
        next_burst = time.time() + 30
        # Reconnect-after-outage replay: SIM_REPLAY envelopes at the real agent's replay pace (20 ms).
        for _ in range(int(os.environ.get("SIM_REPLAY", "0")) if self.behaviour == "normal" else 0):
            await ws.send(self.envelope("heartbeat", heartbeat_payload(self.i)))
            self.sent += 1
            await asyncio.sleep(0.02)
        while time.time() < until:
            await ws.send(self.envelope("heartbeat", heartbeat_payload(self.i)))
            self.sent += 1
            if self.behaviour == "burst" and time.time() >= next_burst:
                for _ in range(20):
                    await ws.send(self.envelope("heartbeat", heartbeat_payload(self.i)))
                    self.sent += 1
                next_burst = time.time() + 30
            await asyncio.sleep(max(0.0, min(interval, until - time.time())))


def _online_window() -> float:
    """The server's online window, so the expectation matches what the server will say."""
    try:
        return float(os.environ.get("MRM_ONLINE_WINDOW_S", "15"))
    except ValueError:
        return 15.0


def sample_process(pid: int) -> dict:
    """RSS of the server process, for the leak check the spec asks for in a soak."""
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return {"rss_mb": round(int(line.split()[1]) / 1024, 1)}
    except OSError:
        pass
    return {}


def sample_db(path: str) -> dict:
    try:
        return {"db_mb": round(os.path.getsize(path) / (1024 * 1024), 2)}
    except OSError:
        return {}


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--agents", type=int, default=250)
    ap.add_argument("--duration", type=float, default=45)
    ap.add_argument("--interval", type=float, default=5)
    ap.add_argument("--server", default="http://127.0.0.1:8095")
    ap.add_argument("--password", default="ChangeMe!2026")
    ap.add_argument("--soak-hours", type=float, default=0,
                    help="run this long instead of --duration, sampling the server as it goes")
    ap.add_argument("--sample-s", type=float, default=60, help="soak sample interval")
    ap.add_argument("--server-pid", type=int, default=0, help="server pid, for RSS sampling")
    ap.add_argument("--db-path", default="", help="database file, for growth sampling")
    ap.add_argument("--soak-csv", default="", help="write samples here as CSV")
    args = ap.parse_args()
    base = args.server.rstrip("/")
    duration = args.soak_hours * 3600 if args.soak_hours else args.duration

    async with httpx.AsyncClient(base_url=base, timeout=60) as http:
        login = await http.post("/api/v1/auth/login",
                                json={"username": "admin", "password": args.password})
        login.raise_for_status()
        admin = login.json()["token"]
        auth = {"Authorization": f"Bearer {admin}"}

        t0 = time.time()
        codes: list[str] = []
        for _ in range(args.agents):
            r = await http.post("/api/v1/enrollment-codes", headers=auth,
                                json={"type": "server", "group": "Load Test"})
            r.raise_for_status()
            codes.append(r.json()["code"])
        print(f"enrollment codes: {len(codes)} in {time.time() - t0:.1f}s")

        t0 = time.time()

        async def enroll(i: int, code: str) -> SimAgent:
            r = await http.post("/api/v1/agent/enroll", json={
                "code": code, "hw_fingerprint": f"sha256:sim{i:03d}",
                "hostname": f"SIM-{i:03d}", "os": "windows",
                "os_version": "2025Server", "arch": "AMD64", "agent_version": AGENT_VERSION,
            })
            r.raise_for_status()
            d = r.json()
            return SimAgent(i, base, d["device_id"], d["device_token"],
                            behaviour_for(i, args.agents))

        agents = await asyncio.gather(*[enroll(i, c) for i, c in enumerate(codes)])
        t_enroll = time.time() - t0
        mix: dict[str, int] = {}
        for a in agents:
            mix[a.behaviour] = mix.get(a.behaviour, 0) + 1
        print(f"enrolled: {len(agents)} devices in {t_enroll:.1f}s "
              f"({len(agents) / max(t_enroll, 0.001):.1f}/s), mix {mix}")

        t0 = time.time()
        tasks = [asyncio.create_task(a.run(duration, args.interval)) for a in agents]

        async def fleet_snapshot() -> list[dict]:
            r = await http.get("/api/v1/devices", headers=auth)
            r.raise_for_status()
            return [d for d in r.json()["devices"]
                    if str(d.get("hostname", "")).startswith("SIM-")]

        snapshot: list[dict] = []

        samples: list[dict] = []
        soak = bool(args.soak_hours)
        if soak:
            csv_fh = open(args.soak_csv, "w", encoding="utf-8") if args.soak_csv else None
            if csv_fh:
                csv_fh.write("ts,elapsed_s,agents_connected,queue_depth,accepted,duplicates,"
                             "dropped,rss_mb,db_mb\n")
            while any(not t.done() for t in tasks):
                await asyncio.sleep(args.sample_s)
                try:
                    h = (await http.get("/healthz")).json()
                except Exception:  # noqa: BLE001 - a soak keeps going through a blip
                    continue
                row = {"ts": now_iso(), "elapsed_s": round(time.time() - t0),
                       "agents_connected": h.get("agents_connected"),
                       "queue_depth": h.get("queue_depth"), "accepted": h.get("accepted"),
                       "duplicates": h.get("duplicates"), "dropped": h.get("dropped")}
                row.update(sample_process(args.server_pid) if args.server_pid else {})
                row.update(sample_db(args.db_path) if args.db_path else {})
                samples.append(row)
                if csv_fh:
                    csv_fh.write(",".join(str(row.get(k, "")) for k in
                                          ("ts", "elapsed_s", "agents_connected", "queue_depth",
                                           "accepted", "duplicates", "dropped", "rss_mb", "db_mb"))
                                 + "\n")
                    csv_fh.flush()
        else:
            await asyncio.sleep(min(3.0, duration / 2))
            print(f"connected within 3s: {sum(1 for a in agents if a.connected)}/{len(agents)}")
            # read the fleet one second before the run ends, while the sessions are still
            # open: after they close every agent looks offline, which is correct but says
            # nothing about whether the server kept up during the run
            await asyncio.sleep(max(0.0, duration - min(3.0, duration / 2) - 1.0))
            snapshot = await fleet_snapshot()

        await asyncio.gather(*tasks, return_exceptions=True)
        t_run = time.time() - t0

        sent = sum(a.sent for a in agents)
        errs = [e for a in agents for e in a.errors]
        reconnects = sum(a.reconnects for a in agents)
        print(f"session window: {t_run:.1f}s, messages sent: {sent} "
              f"({sent / max(t_run, 0.001):.1f} msg/s), flapping reconnects: {reconnects}")
        print(f"agents that connected: {sum(1 for a in agents if a.sent > 0)}/{len(agents)}")
        print(f"session errors: {len(errs)}")
        for e in errs[:5]:
            print("  -", e)

        health = (await http.get("/healthz")).json()
        print("healthz:", {k: health.get(k) for k in
                           ("status", "agents_connected", "queue_depth", "accepted",
                            "duplicates", "dropped")})

        sim = snapshot or await fleet_snapshot()
        online = [d for d in sim if d.get("status") == "online"]
        want = expected_online(agents, _online_window())
        print(f"server reports: {len(sim)} simulated devices, {len(online)} online "
              f"(expected {want}: offline-behaviour agents are meant to drop out)")
        lat = [d.get("latency_ms") for d in sim if isinstance(d.get("latency_ms"), (int, float))]
        if lat:
            print(f"heartbeat latency ms: median {statistics.median(lat):.1f}, max {max(lat):.1f}")

        # ingest proof: the agents' data must be in the history, not just in memory
        written = 0
        checked = 0
        for d in [x for x in sim if x.get("status") == "online"][:5]:
            r = await http.get(f"/api/v1/devices/{d['id']}/history?minutes=5", headers=auth)
            if r.status_code != 200:
                continue
            checked += 1
            if r.json().get("points"):
                written += 1
        print(f"history written for {written}/{checked} sampled devices")

        failures: list[str] = []
        if len(online) < want:
            failures.append(f"only {len(online)}/{want} agents that should be online are online")
        if health.get("dropped"):
            failures.append(f"server dropped {health['dropped']} messages")
        if checked and written < checked:
            failures.append(f"history missing for {checked - written} sampled devices")
        if not soak and errs:
            failures.append(f"{len(errs)} session errors")
        if samples:
            rss = [s["rss_mb"] for s in samples if "rss_mb" in s]
            if len(rss) >= 4:
                growth = rss[-1] - rss[0]
                print(f"soak: {len(samples)} samples, server RSS {rss[0]} -> {rss[-1]} MB "
                      f"(growth {growth:+.1f} MB), peak queue {max(s['queue_depth'] or 0 for s in samples)}")
                if growth > max(100.0, 0.25 * rss[0]):
                    failures.append(f"server RSS grew {growth:.1f} MB over the soak (possible leak)")

        print("RESULT:", "PASS" if not failures else "FAIL",
              f"(online {len(online)}/{len(agents)}, sent {sent}, dropped {health.get('dropped')})")
        for f in failures:
            print("  -", f)
        return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))

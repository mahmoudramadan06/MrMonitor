"""Real-process proof of the large-copy-to-USB alert (spec 8): a real server, a real enrolled agent
process, real events over the WebSocket. Only the OS probe is faked: the agent is started through a
wrapper that replaces removable_volumes() with a value read from a file, so no physical stick is needed.
It proves the wiring (agent event -> ingest -> alert rule -> API); it does NOT prove the real
Windows/Linux removable-volume detection (needs a real USB stick)."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
MB = 1024 * 1024

WRAPPER = r'''
import sys
from pathlib import Path
from agent.adapters.base import OSAdapter, ok
USED = Path(sys.argv.pop(1))
def fake(self):
    return ok({"volumes": [{"mount": "/media/e2e-stick", "label": "E2E-STICK",
                            "used": int(USED.read_text()), "total": 64 * 1024 ** 3}]})
OSAdapter.removable_volumes = fake
from agent.__main__ import main
raise SystemExit(main(sys.argv[1:]))
'''


def free_port() -> int:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="mrm-usb-e2e-"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    env = dict(os.environ, MRM_DATA_DIR=str(work / "srv"), MRM_DB_URL=f"sqlite:///{work}/srv.db",
               PYTHONPATH=str(ROOT))
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "server.main:app", "--host", "127.0.0.1",
                               "--port", str(port)], cwd=ROOT, env=env,
                              stdout=open(work / "server.log", "w"), stderr=subprocess.STDOUT)
    agent = None
    try:
        client = httpx.Client(timeout=5)
        for _ in range(60):
            try:
                if client.get(f"{base}/healthz").status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.5)
        else:
            raise SystemExit("server never came up")
        tok = client.post(f"{base}/api/v1/auth/login",
                          json={"username": "admin", "password": "ChangeMe!2026"}).json()["token"]
        hdr = {"Authorization": f"Bearer {tok}"}
        code = client.post(f"{base}/api/v1/enrollment-codes", headers=hdr,
                           json={"type": "user", "group": "E2E"}).json()["code"]
        adir = work / "agent"
        r = subprocess.run([sys.executable, "-m", "agent", "--data-dir", str(adir), "enroll",
                            "--server-url", base, "--code", code], cwd=ROOT, env=env, capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr
        cfg_path = adir / "agent.json"
        cfg = json.loads(cfg_path.read_text()); cfg["event_interval_s"] = 10
        cfg_path.write_text(json.dumps(cfg))

        used = work / "used.txt"
        used.write_text(str(100 * MB))
        (work / "wrap.py").write_text(WRAPPER)
        agent = subprocess.Popen([sys.executable, str(work / "wrap.py"), str(used), "--data-dir", str(adir), "run"],
                                 cwd=ROOT, env=env, stdout=open(work / "agent.log", "w"), stderr=subprocess.STDOUT)

        def usb_alerts():
            return [a for a in client.get(f"{base}/api/v1/alerts?limit=50", headers=hdr).json()["alerts"]
                    if a["rule"] == "usb_large_copy" and a["state"] != "resolved"]

        def wait_events(n_min: int, timeout: int = 40) -> list:
            for _ in range(timeout):
                devs = client.get(f"{base}/api/v1/devices", headers=hdr).json()["devices"]
                if devs:
                    ev = client.get(f"{base}/api/v1/devices/{devs[0]['id']}/events?event_type=usb_copy_summary",
                                    headers=hdr).json()["events"]
                    if len(ev) >= n_min:
                        return ev
                time.sleep(1)
            raise AssertionError("expected usb_copy_summary events never arrived\n" + (work / "agent.log").read_text()[-1500:])

        time.sleep(14)                      # baseline poll happens, nothing written yet
        assert not usb_alerts()
        used.write_text(str(400 * MB))      # +300 MB: reported, still under the 500 MB default
        ev = wait_events(1)
        assert ev[0]["data"]["total_added"] == 300 * MB and ev[0]["data"]["volume"] == "E2E-STICK", ev
        assert not usb_alerts(), "alert fired under the limit"
        print("300 MB event arrived over the WebSocket, no alert yet: ok", flush=True)
        used.write_text(str(700 * MB))      # +300 MB more: 600 MB since plug-in, over the limit
        wait_events(2)
        for _ in range(15):
            alerts = usb_alerts()
            if alerts:
                break
            time.sleep(1)
        assert len(alerts) == 1 and "Probable large copy to USB" in alerts[0]["message"], alerts
        print("alert:", alerts[0]["message"], flush=True)
    finally:
        for p in (agent, server):
            if p:
                p.terminate()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
    print("E2E-USB-COPY: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

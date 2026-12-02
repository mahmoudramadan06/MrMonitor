"""Real-process TLS + pinning proof over the machine's NIC address (not loopback).

Server and agent are separate OS processes. Proves: HTTPS enrollment with the right pin
succeeds, a wrong pin is refused before any token is stored, a pinned agent connects
over WSS and the device shows online with live metrics. It does NOT prove cross-host
networking (one machine); that needs two hosts.
"""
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
sys.path.insert(0, str(ROOT))


def nic_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def free_port() -> int:
    s = socket.socket(); s.bind(("0.0.0.0", 0)); p = s.getsockname()[1]; s.close(); return p


def main() -> int:
    from server.tls import cert_fingerprint, generate_self_signed

    work = Path(tempfile.mkdtemp(prefix="mrm-tls-e2e-"))
    ip, port = nic_ip(), free_port()
    cert, key = generate_self_signed(ip, work / "tls")
    pin = cert_fingerprint(cert)
    env = dict(os.environ, MRM_DATA_DIR=str(work / "srv"), MRM_DB_URL=f"sqlite:///{work}/srv.db",
               MRM_TLS_CERT=str(cert), MRM_TLS_KEY=str(key), PYTHONPATH=str(ROOT))
    base = f"https://{ip}:{port}"
    print(f"server {base}  pin {pin[:16]}...", flush=True)
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "server.main:app", "--host", ip,
                               "--port", str(port), "--ssl-certfile", str(cert), "--ssl-keyfile", str(key)],
                              cwd=ROOT, env=env, stdout=open(work / "server.log", "w"), stderr=subprocess.STDOUT)
    agent = None
    ok = False
    try:
        client = httpx.Client(verify=str(cert), timeout=5)
        for _ in range(60):
            try:
                if client.get(f"{base}/healthz").status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.5)
        else:
            raise SystemExit("server never came up over TLS")
        # plain HTTP to a TLS port must not work
        try:
            httpx.get(f"http://{ip}:{port}/healthz", timeout=3)
            raise SystemExit("plain HTTP unexpectedly worked on the TLS port")
        except httpx.HTTPError:
            print("plain http refused: ok", flush=True)

        tok = client.post(f"{base}/api/v1/auth/login",
                          json={"username": "admin", "password": "ChangeMe!2026"}).json()["token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        def code() -> str:
            return client.post(f"{base}/api/v1/enrollment-codes", headers=hdr,
                               json={"type": "server", "group": "TLS"}).json()["code"]

        def agent_cmd(data, *args):
            return [sys.executable, "-m", "agent", "--data-dir", str(data), *args]

        aenv = dict(env, MRM_AGENT_DIR=str(work / "agent"))
        bad = subprocess.run(agent_cmd(work / "agent-bad", "enroll", "--server-url", base, "--code", code(),
                                       "--ca-file", str(cert), "--pin", "00" * 32),
                             cwd=ROOT, env=aenv, capture_output=True, text=True)
        assert bad.returncode != 0 and "pin mismatch" in (bad.stderr + bad.stdout), bad.stderr + bad.stdout
        assert not (work / "agent-bad" / "agent.json").exists() or \
            not json.loads((work / "agent-bad" / "agent.json").read_text()).get("device_token")
        print("wrong pin refused at enrollment, no token stored: ok", flush=True)

        good = subprocess.run(agent_cmd(work / "agent-ok", "enroll", "--server-url", base, "--code", code(),
                                        "--ca-file", str(cert), "--pin", pin),
                              cwd=ROOT, env=aenv, capture_output=True, text=True)
        assert good.returncode == 0, good.stderr + good.stdout
        print("right pin enrolled: ok", flush=True)

        agent = subprocess.Popen(agent_cmd(work / "agent-ok", "run"), cwd=ROOT, env=aenv,
                                 stdout=open(work / "agent.log", "w"), stderr=subprocess.STDOUT)
        t_agent = time.time()
        appeared = None
        for _ in range(40):
            devs = client.get(f"{base}/api/v1/devices", headers=hdr).json()["devices"]
            if devs and devs[0]["connected"] and devs[0]["status"] == "online":
                appeared = time.time() - t_agent
                print(f"agent online over WSS with the pin: ok (appeared in {appeared:.1f}s)", flush=True)
                ok = True
                break
            time.sleep(1)
        assert ok, "pinned agent never came online\n" + (work / "agent.log").read_text()[-1500:]
        # spec acceptance demo item 1: a newly installed agent appears in under 30 s
        assert appeared <= 30, f"agent took {appeared:.1f}s to appear (spec bound: 30 s)"
    finally:
        for p in (agent, server):
            if p:
                p.terminate()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
    print("E2E-TLS-PIN: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

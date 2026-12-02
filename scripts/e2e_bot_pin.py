"""Real-process proof of the Telegram PIN confirmation (spec 12.6, P4): a real server process, a fake
Telegram API on localhost, real HTTP both ways. Only Telegram itself is faked; the real Telegram API is
not contacted. Flow: set a PIN over the dashboard API, /reboot asks, a wrong PIN is refused, the right PIN
runs it, three wrong PINs lock the bot, and the PIN never shows up in the audit log."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
UPDATES: list = []
SENT: list = []
LOCK = threading.Lock()


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        if self.path.endswith("/getUpdates"):
            off = int(body.get("offset") or 0)
            with LOCK:
                res = [u for u in UPDATES if u["update_id"] >= off]
            if not res:
                time.sleep(0.5)
            out = {"ok": True, "result": res}
        elif self.path.endswith("/sendMessage"):
            with LOCK:
                SENT.append(body["text"])
            out = {"ok": True, "result": {"message_id": 1}}
        else:
            out = {"ok": False}
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def free_port() -> int:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def say(text: str, expect: str, timeout: float = 15) -> str:
    with LOCK:
        n = len(SENT)
        UPDATES.append({"update_id": len(UPDATES) + 1, "message": {"chat": {"id": 7}, "text": text}})
    end = time.time() + timeout
    while time.time() < end:
        with LOCK:
            for t in SENT[n:]:
                if expect in t:
                    return t
        time.sleep(0.2)
    raise AssertionError(f"no reply containing {expect!r} to {text!r}; got {SENT[n:]}")


def main() -> int:
    fake = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=fake.serve_forever, daemon=True).start()
    work = Path(tempfile.mkdtemp(prefix="mrm-pin-e2e-"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    env = dict(os.environ, MRM_DATA_DIR=str(work / "srv"), MRM_DB_URL=f"sqlite:///{work}/srv.db",
               MRM_TELEGRAM_BOT_TOKEN="fake-token", MRM_TELEGRAM_CHAT_ID="7",
               MRM_TELEGRAM_API_BASE=f"http://127.0.0.1:{fake.server_port}")
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "server.main:app", "--host", "127.0.0.1",
                               "--port", str(port)], cwd=ROOT, env=env,
                              stdout=open(work / "server.log", "w"), stderr=subprocess.STDOUT)
    try:
        client = httpx.Client(timeout=15)
        for _ in range(60):
            try:
                if client.get(f"{base}/healthz").status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.5)
        tok = client.post(f"{base}/api/v1/auth/login",
                          json={"username": "admin", "password": "ChangeMe!2026"}).json()["token"]
        hdr = {"Authorization": f"Bearer {tok}"}
        code = client.post(f"{base}/api/v1/enrollment-codes", headers=hdr,
                           json={"type": "server", "group": "E2E"}).json()["code"]
        r = client.post(f"{base}/api/v1/agent/enroll", json={"code": code, "hostname": "pin-box-1"})
        assert r.status_code in (200, 201), r.text
        pin = "482915"
        r = client.put(f"{base}/api/v1/settings/thresholds", headers=hdr, json={"bot_pin": pin})
        assert r.status_code == 200, r.text
        assert client.get(f"{base}/api/v1/settings/bot-pin", headers=hdr).json() == {"set": True}
        assert pin not in client.get(f"{base}/api/v1/settings/thresholds", headers=hdr).text
        print("PIN set over the API, never returned: ok", flush=True)

        say("/reboot pin-box-1", "/confirm <PIN>")
        say("/confirm", "Wrong PIN (1/3)")
        say("/confirm 000000", "Wrong PIN (2/3)")
        say("/confirm " + pin, "Reboot issued")
        print("wrong PINs refused, right PIN ran the reboot: ok", flush=True)

        say("/reboot pin-box-1", "/confirm <PIN>")
        say("/confirm 111111", "(1/3)")
        say("/confirm 222222", "(2/3)")
        say("/confirm 333333", "locked")
        say("/reboot pin-box-1", "locked")
        print("3 wrong PINs locked the bot: ok", flush=True)

        audit = client.get(f"{base}/api/v1/audit?limit=200", headers=hdr).text
        assert pin not in audit and "111111" not in audit, "a PIN leaked into the audit log"
        assert "reboot" in audit
        print("audit has the actions and no PIN: ok", flush=True)
    finally:
        server.terminate()
        try:
            server.wait(10)
        except subprocess.TimeoutExpired:
            server.kill()
    print("E2E-BOT-PIN: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

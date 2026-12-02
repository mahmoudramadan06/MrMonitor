import json, subprocess, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts" / "gpo"))
import make_codes  # noqa: E402


def test_safe_name():
    assert make_codes.safe_name(" pc-01 ") == "PC-01"
    for bad in ("", "..\\x", "a/b", "x" * 64):
        with pytest.raises(ValueError):
            make_codes.safe_name(bad)


def test_make_codes_against_fake_server(tmp_path, monkeypatch):
    n = {"i": 0}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path.endswith("/auth/login"):
                out = {"token": "t"} if body["password"] == "pw" else None
            else:
                assert self.headers["Authorization"] == "Bearer t" and body["ttl_hours"] == 5
                n["i"] += 1
                out = {"code": f"MRM-{n['i']:04d}"}
            self.send_response(200 if out else 401)
            self.end_headers()
            self.wfile.write(json.dumps(out or {}).encode())

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    hosts = tmp_path / "h.txt"
    hosts.write_text("# c\npc1\nPC2\n\n")
    monkeypatch.setenv("MRM_ADMIN_PASSWORD", "pw")
    rc = make_codes.main(["--server", f"http://127.0.0.1:{srv.server_port}", "--user", "a",
                          "--hosts", str(hosts), "--out", str(tmp_path / "o"), "--ttl-hours", "5"])
    srv.shutdown()
    assert rc == 0
    assert (tmp_path / "o" / "PC1.code").read_text() == "MRM-0001"
    assert (tmp_path / "o" / "PC2.code").read_text() == "MRM-0002"


def test_no_password_refused(tmp_path, monkeypatch):
    monkeypatch.delenv("MRM_ADMIN_PASSWORD", raising=False)
    (tmp_path / "h").write_text("pc1\n")
    assert make_codes.main(["--server", "http://x", "--user", "a", "--hosts", str(tmp_path / "h"),
                            "--out", str(tmp_path / "o")]) == 2

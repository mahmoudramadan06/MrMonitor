"""API failure-case tests: every bad input must get an honest, specific rejection.

Runs the real FastAPI app in-process (TestClient) against a throwaway data dir.
This module must set MRM_DATA_DIR before any server import, and it must stay the
alphabetically first test module so no other test binds the config first.
"""
from __future__ import annotations

import os
import tempfile

import pytest

_tmp = tempfile.mkdtemp(prefix="mrm-test-api-")
os.environ["MRM_DATA_DIR"] = _tmp
os.environ["MRM_DB_URL"] = f"sqlite:///{_tmp}/test.db"

from fastapi.testclient import TestClient  # noqa: E402

from server.main import app  # noqa: E402


def _client() -> TestClient:
    return TestClient(app)


def _login(client: TestClient) -> str:
    r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "ChangeMe!2026"})
    assert r.status_code == 200, r.text
    return r.json()["token"]


def test_login_wrong_password_rejected():
    with _client() as c:
        r = c.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})
        assert r.status_code == 401 and r.json()["detail"] == "invalid_credentials"


def test_devices_require_auth():
    with _client() as c:
        assert c.get("/api/v1/devices").status_code in (401, 403)


def test_garbage_token_rejected():
    with _client() as c:
        r = c.get("/api/v1/devices", headers={"Authorization": "Bearer not-a-jwt"})
        assert r.status_code in (401, 403)


def test_tampered_jwt_rejected():
    with _client() as c:
        token = _login(c)
        head, payload, sig = token.split(".")
        forged = f"{head}.{payload}X.{sig}"
        r = c.get("/api/v1/devices", headers={"Authorization": f"Bearer {forged}"})
        assert r.status_code in (401, 403)


def test_enroll_bogus_code_rejected():
    with _client() as c:
        r = c.post("/api/v1/agent/enroll", json={
            "code": "MRM-0000-0000-0000", "hw_fingerprint": "sha256:x",
            "hostname": "h", "os": "linux", "os_version": "1", "arch": "x86_64",
            "agent_version": "0.1.0"})
        assert r.status_code == 403 and r.json()["detail"] == "invalid_code"


def test_enrollment_code_is_single_use():
    with _client() as c:
        token = _login(c)
        r = c.post("/api/v1/enrollment-codes", headers={"Authorization": f"Bearer {token}"},
                   json={"type": "server", "group": "G"})
        assert r.status_code == 201
        code = r.json()["code"]
        body = {"code": code, "hw_fingerprint": "sha256:a", "hostname": "h1",
                "os": "linux", "os_version": "1", "arch": "x86_64", "agent_version": "0.1.0"}
        first = c.post("/api/v1/agent/enroll", json=body)
        assert first.status_code == 201, first.text
        body["hw_fingerprint"] = "sha256:b"
        second = c.post("/api/v1/agent/enroll", json=body)
        assert second.status_code == 403 and second.json()["detail"] == "code_already_used"


def test_ingest_without_token_rejected():
    with _client() as c:
        r = c.post("/api/v1/agent/ingest", json={"messages": []})
        assert r.status_code == 401


def test_ingest_invalid_token_rejected():
    with _client() as c:
        r = c.post("/api/v1/agent/ingest", json={"messages": []},
                   headers={"Authorization": "Bearer bogus"})
        assert r.status_code == 401


def test_free_text_command_type_rejected():
    with _client() as c:
        token = _login(c)
        r = c.post("/api/v1/enrollment-codes", headers={"Authorization": f"Bearer {token}"},
                   json={"type": "server", "group": "G"})
        code = r.json()["code"]
        dev = c.post("/api/v1/agent/enroll", json={
            "code": code, "hw_fingerprint": "sha256:z", "hostname": "hz",
            "os": "linux", "os_version": "1", "arch": "x86_64", "agent_version": "0.1.0"}).json()
        r = c.post(f"/api/v1/devices/{dev['device_id']}/commands",
                   headers={"Authorization": f"Bearer {token}"},
                   json={"type": "shell.exec", "params": {"cmd": "rm -rf /"}})
        assert r.status_code == 422 and r.json()["detail"] == "command_type_not_allowed"


def test_command_for_missing_device_404():
    with _client() as c:
        token = _login(c)
        r = c.post("/api/v1/devices/does-not-exist/commands",
                   headers={"Authorization": f"Bearer {token}"},
                   json={"type": "agent.refresh", "params": {}})
        assert r.status_code == 404


def test_ping_missing_device_404():
    with _client() as c:
        token = _login(c)
        r = c.post("/api/v1/devices/does-not-exist/ping",
                   headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 404


def test_change_password_wrong_old_rejected():
    with _client() as c:
        token = _login(c)
        r = c.post("/api/v1/auth/change-password", headers={"Authorization": f"Bearer {token}"},
                   json={"username": "admin", "old_password": "nope", "new_password": "LongEnough!9"})
        assert r.status_code == 403


def test_enrollment_code_creation_requires_auth():
    with _client() as c:
        r = c.post("/api/v1/enrollment-codes", json={"type": "server", "group": "G"})
        assert r.status_code in (401, 403)


def test_ws_agent_requires_token():
    with _client() as c:
        with pytest.raises(Exception):
            with c.websocket_connect("/ws/agent"):
                pass


def test_ws_agent_bad_token_rejected():
    with _client() as c:
        with pytest.raises(Exception):
            with c.websocket_connect("/ws/agent", headers={"Authorization": "Bearer bogus"}):
                pass


def test_ingest_oversized_batch_rejected():
    with _client() as c:
        token = _login(c)
        r = c.post("/api/v1/enrollment-codes", headers={"Authorization": f"Bearer {token}"},
                   json={"type": "server", "group": "G"})
        code = r.json()["code"]
        dev = c.post("/api/v1/agent/enroll", json={
            "code": code, "hw_fingerprint": "sha256:big", "hostname": "hb",
            "os": "linux", "os_version": "1", "arch": "x86_64", "agent_version": "0.1.0"}).json()
        big = {"messages": [{"type": "heartbeat"}] * 10001}
        r = c.post("/api/v1/agent/ingest", json=big,
                   headers={"Authorization": f"Bearer {dev['device_token']}"})
        assert r.status_code == 413 and r.json()["detail"] == "batch_too_large"


def test_expired_enrollment_code_rejected():
    from datetime import timedelta

    from server.db import EnrollmentCode, SessionLocal, utcnow
    with _client() as c:
        token = _login(c)
        r = c.post("/api/v1/enrollment-codes", headers={"Authorization": f"Bearer {token}"},
                   json={"type": "server", "group": "G"})
        code = r.json()["code"]
        from server.security import sha256_hex
        session = SessionLocal()
        try:
            row = session.query(EnrollmentCode).filter_by(code_hash=sha256_hex(code)).one()
            row.expires_at = utcnow() - timedelta(seconds=1)
            session.commit()
        finally:
            session.close()
        r = c.post("/api/v1/agent/enroll", json={
            "code": code, "hw_fingerprint": "sha256:exp", "hostname": "hx",
            "os": "linux", "os_version": "1", "arch": "x86_64", "agent_version": "0.1.0"})
        assert r.status_code == 403 and r.json()["detail"] == "code_expired"


def test_ws_agent_oversized_message_closed():
    with _client() as c:
        token = _login(c)
        r = c.post("/api/v1/enrollment-codes", headers={"Authorization": f"Bearer {token}"},
                   json={"type": "server", "group": "G"})
        code = r.json()["code"]
        dev = c.post("/api/v1/agent/enroll", json={
            "code": code, "hw_fingerprint": "sha256:wsbig", "hostname": "wsbig",
            "os": "linux", "os_version": "1", "arch": "x86_64", "agent_version": "0.1.0"}).json()
        with c.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {dev['device_token']}"}) as ws:
            ws.receive_json()  # welcome
            ws.send_text("x" * (300 * 1024))
            with pytest.raises(Exception):
                ws.receive_json()  # server closed (4409)


def test_audit_filters():
    with _client() as c:
        token = _login(c)
        h = {"Authorization": f"Bearer {token}"}
        r = c.get("/api/v1/audit?action=login&result=ok", headers=h)
        assert r.status_code == 200
        entries = r.json()["entries"]
        assert entries and all(e["action"] == "login" and e["result"] == "ok" for e in entries)
        r = c.get("/api/v1/audit?actor=nobody-exists", headers=h)
        assert r.json()["entries"] == []


def test_enroll_bad_codes_are_rate_limited_and_not_audited_after_the_limit():
    from server.api import routes_agents as ra
    from server.db import AuditLog, SessionLocal
    ra._enroll_failures.clear()
    body = {"code": "MRM-1111-1111-1111", "hostname": "h"}
    try:
        with _client() as c:
            codes = [c.post("/api/v1/agent/enroll", json=body).status_code for _ in range(ra.ENROLL_MAX_FAILURES + 3)]
            assert codes[:ra.ENROLL_MAX_FAILURES] == [403] * ra.ENROLL_MAX_FAILURES
            assert codes[ra.ENROLL_MAX_FAILURES:] == [429] * 3
            s = SessionLocal()
            n = s.query(AuditLog).filter(AuditLog.action == "enroll", AuditLog.result == "invalid_code").count()
            s.close()
            assert n >= ra.ENROLL_MAX_FAILURES            # the first ones are audited, the flood is not
    finally:
        ra._enroll_failures.clear()


def test_enrollment_code_ttl_is_bounded():
    with _client() as c:
        tok = _login(c)
        for bad in (0, -5, 100000):
            r = c.post("/api/v1/enrollment-codes", json={"ttl_hours": bad}, headers={"Authorization": f"Bearer {tok}"})
            assert r.status_code == 422

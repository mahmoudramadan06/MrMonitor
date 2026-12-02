"""Beyond-spec hardening: security headers, login rate limiting, bucketed history."""
from __future__ import annotations

import os as _os
import tempfile as _tempfile

if "MRM_DATA_DIR" not in _os.environ:  # standalone runs must never touch the live DB
    _tmp = _tempfile.mkdtemp(prefix="mrm-test-")
    _os.environ["MRM_DATA_DIR"] = _tmp
    _os.environ["MRM_DB_URL"] = f"sqlite:///{_tmp}/test.db"

from datetime import timedelta

from fastapi.testclient import TestClient

from server.api import routes_dashboard
from server.db import Device, MetricSample, SessionLocal, utcnow
from server.main import app


def _login(client):
    routes_dashboard._login_failures.clear()
    routes_dashboard._account_failures.clear()
    r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "ChangeMe!2026"})
    return r.json()["token"]


def test_security_headers_present():
    with TestClient(app) as c:
        r = c.get("/healthz")
        assert r.headers["X-Content-Type-Options"] == "nosniff"
        assert r.headers["X-Frame-Options"] == "DENY"
        assert r.headers["Referrer-Policy"] == "no-referrer"
        r = c.get("/")
        assert "default-src 'self'" in r.headers["Content-Security-Policy"]


def test_login_rate_limit_after_five_failures():
    with TestClient(app) as c:
        routes_dashboard._login_failures.clear()
        routes_dashboard._account_failures.clear()
        for _ in range(5):
            r = c.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})
            assert r.status_code == 401
        r = c.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})
        assert r.status_code == 429 and r.json()["detail"] == "too_many_attempts"
        # even the right password is refused while limited
        r = c.post("/api/v1/auth/login", json={"username": "admin", "password": "ChangeMe!2026"})
        assert r.status_code == 429
        routes_dashboard._login_failures.clear()
        routes_dashboard._account_failures.clear()


def test_successful_login_clears_failures():
    with TestClient(app) as c:
        routes_dashboard._login_failures.clear()
        routes_dashboard._account_failures.clear()
        for _ in range(4):
            c.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})
        r = c.post("/api/v1/auth/login", json={"username": "admin", "password": "ChangeMe!2026"})
        assert r.status_code == 200
        for _ in range(4):
            assert c.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
        routes_dashboard._login_failures.clear()
        routes_dashboard._account_failures.clear()


def test_history_long_window_is_bucketed_with_honest_nulls():
    session = SessionLocal()
    try:
        if session.get(Device, "hist-1") is None:
            session.add(Device(id="hist-1", hostname="hist-01", type="server", token_hash="x", revoked=False))
        session.query(MetricSample).filter(MetricSample.device_id == "hist-1").delete()
        now = utcnow()
        # samples in the first and last sixth of a 24h window, silence in between
        for i in range(10):
            session.add(MetricSample(device_id="hist-1", ts=now - timedelta(hours=23, minutes=-i * 3),
                                     cpu=50.0, ram=60.0, seq=i))
            session.add(MetricSample(device_id="hist-1", ts=now - timedelta(minutes=60 - i * 3),
                                     cpu=70.0, ram=65.0, seq=100 + i))
        session.commit()
    finally:
        session.close()
    with TestClient(app) as c:
        token = _login(c)
        r = c.get("/api/v1/devices/hist-1/history?minutes=1440",
                  headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        d = r.json()
        assert d["bucketed"] is True and d["bucket_seconds"] > 0
        points = d["points"]
        assert len(points) >= 24
        non_null = [p for p in points if p["cpu"] is not None]
        null = [p for p in points if p["cpu"] is None]
        assert len(non_null) >= 2, "bucketed averages missing"
        assert len(null) >= len(points) // 2, "silent middle must come back as explicit nulls"
        first = [p for p in non_null if p["cpu"] == 50.0]
        last = [p for p in non_null if p["cpu"] == 70.0]
        assert first and last


def test_history_short_window_stays_raw():
    with TestClient(app) as c:
        token = _login(c)
        r = c.get("/api/v1/devices/hist-1/history?minutes=60",
                  headers={"Authorization": f"Bearer {token}"})
        assert r.json()["bucketed"] is False


def test_deactivated_user_token_dies_immediately():
    from server.db import User, SessionLocal
    with TestClient(app) as c:
        token = _login(c)
        h = {"Authorization": f"Bearer {token}"}
        assert c.get("/api/v1/devices", headers=h).status_code == 200
        session = SessionLocal()
        try:
            u = session.scalar(__import__("sqlalchemy").select(User).where(User.username == "admin"))
            u.active = False
            session.commit()
        finally:
            session.close()
        try:
            r = c.get("/api/v1/devices", headers=h)
            assert r.status_code == 401 and r.json()["detail"] == "account_inactive"
        finally:
            session = SessionLocal()
            try:
                u = session.scalar(__import__("sqlalchemy").select(User).where(User.username == "admin"))
                u.active = True
                session.commit()
            finally:
                session.close()


def test_expired_token_rejected():
    from server.security import issue_jwt
    token, _ = issue_jwt("admin", "admin", ttl_minutes=-1)
    with TestClient(app) as c:
        r = c.get("/api/v1/devices", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 401


def test_account_lockout_holds_across_ip_addresses_and_clears_on_success():
    """Spec §12.4: ten failures on ONE account lock it for 15 min even when each comes from a new IP."""
    import time
    from server.api import routes_dashboard as rd
    from tests.test_rbac import TestClient, app
    rd._login_failures.clear(); rd._account_failures.clear()
    try:
        with TestClient(app) as c:
            for i in range(rd._ACCOUNT_MAX_FAILURES):
                r = c.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"},
                           headers={"X-Forwarded-For": f"10.9.0.{i + 1}"})
                assert r.status_code == 401
                rd._login_failures.clear()                   # stands in for a different source IP each time
            rd._login_failures.clear()                       # per-IP limiter out of the picture
            r = c.post("/api/v1/auth/login", json={"username": "admin", "password": "ChangeMe!2026"})
            assert r.status_code == 429                      # even the right password is refused while locked
            other = c.post("/api/v1/auth/login", json={"username": "nobody-else", "password": "x"})
            assert other.status_code == 401                  # other accounts are unaffected
            rd._account_failures["admin"] = [time.time() - rd._ACCOUNT_WINDOW_S - 1] * 10   # window passes
            ok = c.post("/api/v1/auth/login", json={"username": "admin", "password": "ChangeMe!2026"})
            assert ok.status_code == 200 and "admin" not in rd._account_failures
    finally:
        rd._login_failures.clear(); rd._account_failures.clear()

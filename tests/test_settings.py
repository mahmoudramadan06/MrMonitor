"""Runtime settings: thresholds API, validation, audit, engine override."""
from __future__ import annotations

import os as _os
import tempfile as _tempfile

if "MRM_DATA_DIR" not in _os.environ:  # standalone runs must never touch the live DB
    _tmp = _tempfile.mkdtemp(prefix="mrm-test-")
    _os.environ["MRM_DATA_DIR"] = _tmp
    _os.environ["MRM_DB_URL"] = f"sqlite:///{_tmp}/test.db"

from fastapi.testclient import TestClient

from server.db import AuditLog, SessionLocal
from server.main import app


def _login(client):
    r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "ChangeMe!2026"})
    return r.json()["token"]


def test_thresholds_get_defaults_and_put():
    with TestClient(app) as c:
        token = _login(c)
        h = {"Authorization": f"Bearer {token}"}
        r = c.get("/api/v1/settings/thresholds", headers=h)
        assert r.status_code == 200
        th = r.json()["thresholds"]
        assert th["cpu_alert_percent"]["value"] == 90.0
        assert "label" in th["disk_warn_percent"]

        r = c.put("/api/v1/settings/thresholds", headers=h, json={"cpu_alert_percent": 75})
        assert r.status_code == 200 and r.json()["changed"] == {"cpu_alert_percent": "75"}
        r = c.get("/api/v1/settings/thresholds", headers=h)
        assert r.json()["thresholds"]["cpu_alert_percent"]["value"] == 75.0

        session = SessionLocal()
        try:
            rows = session.query(AuditLog).filter(AuditLog.action == "settings_change").all()
            assert rows and rows[-1].params == {"cpu_alert_percent": "75"}
        finally:
            session.close()

        # restore default for other tests
        c.put("/api/v1/settings/thresholds", headers=h, json={"cpu_alert_percent": 90})


def test_thresholds_validation():
    with TestClient(app) as c:
        token = _login(c)
        h = {"Authorization": f"Bearer {token}"}
        r = c.put("/api/v1/settings/thresholds", headers=h, json={"nope": 1})
        assert r.status_code == 422 and "unknown_setting" in r.json()["detail"]
        r = c.put("/api/v1/settings/thresholds", headers=h, json={"cpu_alert_percent": "banana"})
        assert r.status_code == 422 and "invalid_value" in r.json()["detail"]


def test_engine_uses_override():
    import asyncio
    from server.alerts.engine import AlertEngine
    from server.db import Alert, Device, SessionLocal, utcnow
    from server.settings import set_threshold

    session = SessionLocal()
    try:
        if session.get(Device, "th-1") is None:
            session.add(Device(id="th-1", hostname="th-01", type="server", token_hash="x", revoked=False))
        session.query(Alert).filter(Alert.device_id == "th-1").delete()
        set_threshold(session, "cpu_alert_percent", "40")
        set_threshold(session, "cpu_alert_duration_s", "0")
        session.commit()
    finally:
        session.close()

    class _NoopHub:
        async def broadcast(self, _msg):
            pass
    engine = AlertEngine(_NoopHub())
    payload = {"metrics": {"cpu": {"status": "ok", "data": {"percent": 55.0}},
                           "memory": {"status": "ok", "data": {"percent": 10.0}}}}
    session = SessionLocal()
    try:
        device = session.get(Device, "th-1")
        asyncio.run(engine.evaluate_metrics(device, payload))
        rows = session.query(Alert).filter(Alert.device_id == "th-1", Alert.rule == "cpu_high").all()
        assert rows, "40% override must open cpu_high at 55% CPU"
        # restore
        set_threshold(session, "cpu_alert_percent", "90")
        set_threshold(session, "cpu_alert_duration_s", "300")
        session.commit()
    finally:
        session.close()

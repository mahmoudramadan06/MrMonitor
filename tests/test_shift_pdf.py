"""Shift PDF report: data assembly, PDF bytes, endpoint auth + audit."""
from __future__ import annotations

import os as _os
import tempfile as _tempfile

if "MRM_DATA_DIR" not in _os.environ:  # standalone runs must never touch the live DB
    _tmp = _tempfile.mkdtemp(prefix="mrm-test-")
    _os.environ["MRM_DATA_DIR"] = _tmp
    _os.environ["MRM_DB_URL"] = f"sqlite:///{_tmp}/test.db"

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from server.db import Alert, AuditLog, Device, DeviceEvent, MetricSample, SessionLocal
from server.main import app
from server.reports.shift_pdf import build_shift_pdf, collect_shift_data, shift_window
from server.scheduler.shift import ShiftSchedule


def _seed_window(session, start):
    session.query(MetricSample).delete()
    session.query(DeviceEvent).delete()
    session.query(Alert).delete()
    session.query(Device).delete()
    session.add(Device(id="rep-1", hostname="db-01", display_name="DB One", type="server",
                       token_hash="x", revoked=False))
    session.add(Device(id="rep-2", hostname="silent-01", type="user", token_hash="y", revoked=False))
    for i in range(6):
        session.add(MetricSample(device_id="rep-1", ts=start + timedelta(minutes=i),
                                 received_at=start + timedelta(minutes=i),
                                 cpu=10.0 + i * 10, ram=40.0, seq=i))
    session.add(DeviceEvent(device_id="rep-1", event_type="offline", severity="critical",
                            ts=start + timedelta(minutes=3), received_at=start + timedelta(minutes=3)))
    session.add(Alert(device_id="rep-1", rule="cpu_high", severity="critical", state="open",
                      message="cpu", dedupe_key="rep-test-1", opened_at=start + timedelta(minutes=4)))
    session.commit()


def test_shift_data_assembly():
    session = SessionLocal()
    try:
        sched = ShiftSchedule()
        start, end = shift_window(sched)
        _seed_window(session, start)
        data = collect_shift_data(session, start, end)
        assert data["devices_total"] == 2
        assert data["devices_reporting"] == 1
        assert data["devices_silent"] == ["silent-01"]
        row = data["per_device"][0]
        assert row["device"] == "DB One" and row["samples"] == 6
        assert row["cpu_max"] == 60.0 and row["cpu_avg"] == 35.0
        assert data["incidents"][0]["type"] == "offline"
        assert data["alerts"][0]["rule"] == "cpu_high"
    finally:
        session.close()


def test_pdf_bytes_valid():
    session = SessionLocal()
    try:
        sched = ShiftSchedule()
        start, end = shift_window(sched)
        _seed_window(session, start)
        pdf = build_shift_pdf(collect_shift_data(session, start, end), start, end)
        assert pdf[:5] == b"%PDF-"
        assert len(pdf) > 1500
    finally:
        session.close()


def _login(client):
    r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "ChangeMe!2026"})
    return r.json()["token"]


def test_endpoint_requires_auth():
    with TestClient(app) as c:
        assert c.get("/api/v1/reports/shift.pdf").status_code in (401, 403)


def test_endpoint_returns_pdf_and_audits():
    with TestClient(app) as c:
        token = _login(c)
        r = c.get("/api/v1/reports/shift.pdf", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        assert r.headers["content-type"] == "application/pdf"
        assert r.content[:5] == b"%PDF-"
    session = SessionLocal()
    try:
        rows = session.query(AuditLog).filter(AuditLog.action == "report_download").all()
        assert len(rows) >= 1
    finally:
        session.close()


def test_resolve_window_presets_and_custom():
    from datetime import datetime, timezone
    from server.reports.report_pdf import resolve_window
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    s, e, label = resolve_window("2w", now=now)
    assert (e - s).days == 14 and "14 days" in label
    s, e, label = resolve_window("custom", start="2026-11-01", end="2026-11-10", now=now)
    assert s.date().isoformat() == "2026-11-01" and "to" in label
    import pytest as _pt
    with _pt.raises(ValueError):
        resolve_window("5y", now=now)
    with _pt.raises(ValueError):
        resolve_window("custom", start="2026-11-10", end="2026-11-01", now=now)
    with _pt.raises(ValueError):
        resolve_window("custom", now=now)


def test_fleet_endpoint_params_and_validation():
    from server.db import Device, SessionLocal
    session = SessionLocal()
    try:
        if session.get(Device, "rep-1") is None:
            _seed_window(session, __import__("datetime").datetime.now(__import__("datetime").timezone.utc) - __import__("datetime").timedelta(hours=1))
    finally:
        session.close()
    with TestClient(app) as c:
        token = _login(c)
        h = {"Authorization": f"Bearer {token}"}
        r = c.get("/api/v1/reports/fleet.pdf?period=bogus", headers=h)
        assert r.status_code == 422
        r = c.get("/api/v1/reports/fleet.pdf?devices=no-such-device", headers=h)
        assert r.status_code == 404
        r = c.get("/api/v1/reports/fleet.pdf?devices=rep-1&period=3d", headers=h)
        assert r.status_code == 200 and r.content[:5] == b"%PDF-"
        r = c.get("/api/v1/reports/fleet.pdf?period=custom&start=2026-11-01&end=2026-11-30", headers=h)
        assert r.status_code == 200 and r.content[:5] == b"%PDF-"


def test_shift_window_length_follows_schedule_including_overnight():
    from datetime import time
    day = ShiftSchedule()
    s, e = shift_window(day)
    assert e - s == timedelta(hours=7, minutes=30)
    night = ShiftSchedule(start=time(22, 0), end=time(6, 0), workdays=frozenset(range(7)))
    s, e = shift_window(night)
    assert e - s == timedelta(hours=8)           # used to come out negative (-16 h)
    assert s < e


def test_shift_pdf_endpoint_uses_the_configured_schedule(monkeypatch):
    """The report window must come from Settings, not the built-in default."""
    from server.api import routes_reports
    seen = {}
    real = routes_reports.shift_window

    def spy(schedule, *a, **k):
        seen["end"] = schedule.end
        return real(schedule, *a, **k)

    monkeypatch.setattr(routes_reports, "shift_window", spy)
    with TestClient(app) as c:
        token = _login(c)
        h = {"Authorization": f"Bearer {token}"}
        try:
            assert c.put("/api/v1/schedule", headers=h, json={"shift_end": "15:00"}).status_code == 200
            assert c.get("/api/v1/reports/shift.pdf", headers=h).status_code == 200
        finally:
            c.put("/api/v1/schedule", headers=h, json={"shift_end": "16:30"})
    assert str(seen["end"]) == "15:00:00"

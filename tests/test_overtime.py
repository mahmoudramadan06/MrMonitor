"""Overtime (spec §9): after-hours logon auto-marks the device, an admin can mark devices or
everyone with an expiry, overtime devices are monitored as work hours and noted in the digest."""
from datetime import datetime, timedelta, timezone

import pytest

# import first: it sets MRM_DATA_DIR/MRM_DB_URL before server.config binds
from tests.test_rbac import TestClient, app, _hdr, _login

from server import config
from server.scheduler import overtime as ot
from server.scheduler.shift import ShiftSchedule

S = ShiftSchedule()
UTC = timezone.utc


class FakeDevice:
    def __init__(self, type="user", overtime_until=None, hostname="pc"):
        self.type = type
        self.overtime_until = overtime_until
        self.hostname = hostname


def test_auto_until_only_after_hours_and_expires_at_local_midnight():
    # Wed 2026-12-02 20:00 Cairo (UTC+2) = 18:00 UTC -> after shift end, expires Thu 00:00 Cairo
    after = datetime(2026, 12, 2, 18, 0, tzinfo=UTC)
    until = ot.auto_until(after, "user", S)
    assert until == datetime(2026, 12, 2, 22, 0, tzinfo=UTC)
    # Wed 12:00 Cairo is inside the shift: no overtime
    assert ot.auto_until(datetime(2026, 12, 2, 10, 0, tzinfo=UTC), "user", S) is None
    # servers are 24/7 and never overtime
    assert ot.auto_until(after, "server", S) is None
    # Saturday 2026-12-05 is outside the default Mon-Fri work week
    assert ot.auto_until(datetime(2026, 12, 5, 10, 0, tzinfo=UTC), "user", S) is not None
    # Friday is a workday by default, so midday Friday is not after hours
    assert ot.auto_until(datetime(2026, 12, 4, 10, 0, tzinfo=UTC), "user", S) is None


def test_auto_until_honours_config_and_switch(monkeypatch):
    ts = datetime(2026, 12, 2, 18, 0, tzinfo=UTC)
    monkeypatch.setattr(config, "OVERTIME_HOURS", 2)
    assert ot.auto_until(ts, "user", S) == ts + timedelta(hours=2)
    monkeypatch.setattr(config, "OVERTIME_AUTO", False)
    assert ot.auto_until(ts, "user", S) is None


def test_mark_never_shortens_and_expires():
    now = datetime(2026, 12, 2, 18, 0, tzinfo=UTC)
    d = FakeDevice()
    until = ot.mark(d, now + timedelta(hours=3), now=now)
    assert until == now + timedelta(hours=3) and ot.active(d, now)
    # a shorter second mark must not cut the existing one
    assert ot.mark(d, now + timedelta(hours=1), now=now) == now + timedelta(hours=3)
    assert not ot.active(d, now + timedelta(hours=4))      # expired on its own, no flag to clear
    ot.clear(d)
    assert d.overtime_until is None and not ot.active(d, now)


def test_effective_mode_switches_after_hours_to_work_hours():
    now = datetime(2026, 12, 2, 18, 0, tzinfo=UTC)
    assert ot.effective_mode(FakeDevice(), now, S) == "after_hours"
    assert ot.effective_mode(FakeDevice(overtime_until=now + timedelta(hours=1)), now, S) == "work_hours"
    assert ot.effective_mode(FakeDevice(type="server"), now, S) == "work_hours"


def test_ingest_persists_overtime_mark_and_records_the_event():
    from server.db import Device, DeviceEvent, SessionLocal
    from server.realtime.ingest import _persist_overtime

    with TestClient(app):
        s = SessionLocal()
        s.query(DeviceEvent).filter(DeviceEvent.device_id == "ot-dev").delete()
        s.query(Device).filter(Device.id == "ot-dev").delete(); s.commit()
        s.add(Device(id="ot-dev", hostname="pc-ot", type="user", token_hash="t", revoked=False, status="online"))
        s.commit()
        until = datetime(2026, 12, 2, 22, 0, tzinfo=UTC)
        _persist_overtime(s, {"device_id": "ot-dev", "until": until}); s.commit()
        s.expire_all()
        # SQLite hands datetimes back naive; the wall-clock value is what matters here
        assert s.get(Device, "ot-dev").overtime_until.replace(tzinfo=None) == until.replace(tzinfo=None)
        ev = s.query(DeviceEvent).filter(DeviceEvent.device_id == "ot-dev",
                                         DeviceEvent.event_type == "overtime_marked").one()
        assert ev.data["source"] == "auto_logon"
        # a second identical mark must not spam the event log
        _persist_overtime(s, {"device_id": "ot-dev", "until": until}); s.commit()
        assert s.query(DeviceEvent).filter(DeviceEvent.device_id == "ot-dev",
                                           DeviceEvent.event_type == "overtime_marked").count() == 1
        s.query(DeviceEvent).filter(DeviceEvent.device_id == "ot-dev").delete()
        s.query(Device).filter(Device.id == "ot-dev").delete(); s.commit()
        s.close()


def test_overtime_api_sets_clears_and_marks_everyone():
    from server.db import Device, SessionLocal
    with TestClient(app) as c:
        admin = _login(c)
        s = SessionLocal()
        s.query(Device).filter(Device.id.in_(["ot-api-1", "ot-api-2", "ot-api-srv"])).delete()
        s.commit()
        s.add_all([
            Device(id="ot-api-1", hostname="api-1", type="user", token_hash="u1", revoked=False, status="online"),
            Device(id="ot-api-2", hostname="api-2", type="user", token_hash="u2", revoked=False, status="online"),
            Device(id="ot-api-srv", hostname="api-srv", type="server", token_hash="u3", revoked=False, status="online"),
        ])
        s.commit(); s.close()

        r = c.post("/api/v1/devices/ot-api-1/overtime", headers=_hdr(admin), json={"minutes": 90})
        assert r.status_code == 200 and r.json()["overtime_until"]
        dev = [d for d in c.get("/api/v1/devices", headers=_hdr(admin)).json()["devices"] if d["id"] == "ot-api-1"][0]
        assert datetime.fromisoformat(dev["overtime_until"]).replace(tzinfo=None) == \
               datetime.fromisoformat(r.json()["overtime_until"]).replace(tzinfo=None)

        assert c.post("/api/v1/overtime", headers=_hdr(admin), json={}).status_code == 400   # nothing selected
        r = c.post("/api/v1/overtime", headers=_hdr(admin), json={"minutes": 30, "all_devices": True})
        assert r.status_code == 200 and r.json()["count"] >= 2
        # "everyone" means user PCs: servers are 24/7 and are never marked
        s = SessionLocal()
        assert s.get(Device, "ot-api-srv").overtime_until is None
        assert s.get(Device, "ot-api-2").overtime_until is not None
        s.close()

        assert c.delete("/api/v1/devices/ot-api-1/overtime", headers=_hdr(admin)).json()["overtime_until"] is None
        assert c.post("/api/v1/devices/nope/overtime", headers=_hdr(admin), json={}).status_code == 404

        # viewer cannot change it
        from tests.test_rbac import _make_user
        _make_user(c, admin, "otview", "viewer")
        v = _login(c, "otview", "Passw0rd!23456")
        assert c.post("/api/v1/devices/ot-api-2/overtime", headers=_hdr(v), json={"minutes": 30}).status_code in (401, 403)

        s = SessionLocal(); s.query(Device).filter(Device.id.in_(["ot-api-1", "ot-api-2", "ot-api-srv"])).delete(); s.commit(); s.close()


def test_digest_lists_overtime_and_does_not_call_it_left_on():
    from server.db import Alert, Device, DeviceEvent, Digest, MetricSample, SessionLocal
    from server.scheduler import digest as dg

    with TestClient(app):
        s = SessionLocal()
        s.query(Digest).delete(); s.query(MetricSample).delete(); s.query(DeviceEvent).delete()
        s.query(Alert).delete(); s.query(Device).delete(); s.commit()
        end = datetime(2026, 12, 3, 5, 30, tzinfo=UTC)
        start = end - timedelta(hours=24)
        s.add_all([
            Device(id="ot-dg-1", hostname="pc-ot", type="user", token_hash="a", revoked=False, status="online",
                   overtime_until=datetime(2026, 12, 3, 20, 0, tzinfo=UTC)),
            Device(id="ot-dg-2", hostname="pc-left", type="user", token_hash="b", revoked=False, status="online"),
        ])
        s.add_all([
            MetricSample(device_id="ot-dg-1", ts=datetime(2026, 12, 2, 20, 0, tzinfo=UTC),
                         received_at=datetime(2026, 12, 2, 20, 0, tzinfo=UTC)),
            MetricSample(device_id="ot-dg-2", ts=datetime(2026, 12, 2, 20, 0, tzinfo=UTC),
                         received_at=datetime(2026, 12, 2, 20, 0, tzinfo=UTC)),
        ])
        # an alert keeps the digest off the "all clear" early return, which is where the extras live
        s.add(Alert(device_id="ot-dg-2", rule="cpu_high", severity="warning", state="open", dedupe_key="ot-k",
                    message="CPU 95% for 5 min", opened_at=datetime(2026, 12, 2, 19, 0, tzinfo=UTC)))
        s.commit()
        body, _ = dg.build(s, start, end)
        ot_line = body.split("Overtime (monitored as work hours): ")[1].split("\n")[0]
        assert "pc-ot" in ot_line and "Thu 22:00" in ot_line      # 2026-12-03 20:00 UTC = 22:00 Cairo
        left_line = body.split("PCs left on after hours: ")[1].split("\n")[0]
        assert "pc-left" in left_line and "pc-ot" not in left_line     # overtime is not "left on"
        s.query(MetricSample).delete(); s.query(Digest).delete(); s.query(DeviceEvent).delete()
        s.query(Alert).delete(); s.query(Device).delete(); s.commit()
        s.close()

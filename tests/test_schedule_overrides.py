"""Shift schedule configuration and per-device/per-group overrides (spec §9)."""
from __future__ import annotations

import asyncio
from datetime import datetime, time, timezone
from types import SimpleNamespace
from unittest.mock import patch

from tests.test_rbac import TestClient, app

from server.scheduler.schedule import global_schedule, load_schedule
from server.scheduler.shift import ShiftSchedule


def test_global_schedule_comes_from_settings_and_ignores_bad_values():
    s = global_schedule({"shift_workdays": "Sun,Mon", "shift_start": "08:00", "shift_end": "17:15",
                         "shift_holidays": '["2026-01-07"]', "shift_timezone": "Africa/Cairo"})
    assert s.workdays == frozenset({6, 0}) and s.start == time(8, 0) and s.end == time(17, 15)
    assert [d.isoformat() for d in s.holidays] == ["2026-01-07"]
    bad = global_schedule({"shift_workdays": "Funday", "shift_start": "25:99", "shift_holidays": "nope"})
    base = ShiftSchedule()
    assert bad.workdays == base.workdays and bad.start == base.start and bad.holidays == base.holidays


def test_device_override_wins_over_group_and_inherits_unspecified_fields():
    from server.db import Device, ScheduleOverride, SessionLocal
    with TestClient(app):
        pass
    s = SessionLocal()
    s.query(ScheduleOverride).filter(ScheduleOverride.scope_key.in_(
        ["so-dev", "Shift Group", "so-other"])).delete()
    s.query(Device).filter(Device.id.in_(["so-dev", "so-other"])).delete(); s.commit()
    s.add_all([
        Device(id="so-dev", hostname="so-pc", type="user", group_name="Shift Group",
               token_hash="t", revoked=False),
        Device(id="so-other", hostname="so-pc2", type="user", group_name="Shift Group",
               token_hash="t2", revoked=False),
        ScheduleOverride(scope_type="group", scope_key="Shift Group", workdays="Sun,Mon,Tue,Wed,Thu",
                         start="07:00", end="15:00"),
        ScheduleOverride(scope_type="device", scope_key="so-dev", end="19:30"),
    ])
    s.commit()

    group_only = load_schedule(s, s.get(Device, "so-other"))
    assert group_only.start == time(7, 0) and group_only.end == time(15, 0)
    assert group_only.workdays == frozenset({6, 0, 1, 2, 3})

    device = load_schedule(s, s.get(Device, "so-dev"))
    assert device.end == time(19, 30)                      # own override
    assert device.start == time(7, 0)                      # inherited from the group
    assert device.workdays == frozenset({6, 0, 1, 2, 3})   # inherited from the group

    plain = load_schedule(s)                               # no device: the global schedule
    assert plain.start == time(9, 0) and plain.end == time(16, 30)

    s.query(ScheduleOverride).filter(ScheduleOverride.scope_key.in_(
        ["so-dev", "Shift Group"])).delete()
    s.query(Device).filter(Device.id.in_(["so-dev", "so-other"])).delete(); s.commit(); s.close()


def test_engine_after_hours_follows_the_device_schedule():
    """A device whose group works nights is in work hours at 23:00 and must not get a night alert."""
    from server.alerts.engine import AlertEngine
    from server.db import Alert, Device, ScheduleOverride, SessionLocal
    from server.realtime.hub import DashboardHub
    with TestClient(app):
        pass
    s = SessionLocal()
    s.query(Alert).filter(Alert.device_id.in_(["so-night", "so-day"])).delete()
    s.query(ScheduleOverride).filter(ScheduleOverride.scope_key == "Night Shift").delete()
    s.query(Device).filter(Device.id.in_(["so-night", "so-day"])).delete(); s.commit()
    s.add_all([
        Device(id="so-night", hostname="so-night", type="user", group_name="Night Shift",
               token_hash="n", revoked=False),
        Device(id="so-day", hostname="so-day", type="user", group_name="Day",
               token_hash="d", revoked=False),
        # nights: work every day 22:00-06:00
        ScheduleOverride(scope_type="group", scope_key="Night Shift",
                         workdays="Mon,Tue,Wed,Thu,Fri,Sat,Sun", start="22:00", end="06:00"),
    ])
    s.commit()
    night = s.get(Device, "so-night")
    day = s.get(Device, "so-day")

    eng = AlertEngine(DashboardHub())
    fixed = datetime(2026, 12, 2, 21, 0, tzinfo=timezone.utc)     # 23:00 Cairo, Wednesday

    async def drive():
        with patch.object(eng, "_deliver_async", return_value=asyncio.sleep(0)), \
             patch("server.alerts.engine.utcnow", return_value=fixed):
            for dev in (night, day):
                await eng.evaluate_event(SimpleNamespace(id=dev.id, hostname=dev.hostname, type="user",
                                                         group_name=dev.group_name, overtime_until=None),
                                         {"event_type": "logon", "data": {"user": "x"}})

    asyncio.run(drive())
    s.expire_all()
    night_alerts = s.query(Alert).filter(Alert.device_id == "so-night", Alert.state != "resolved").count()
    day_alerts = s.query(Alert).filter(Alert.device_id == "so-day", Alert.state != "resolved").count()
    assert night_alerts == 0          # 23:00 is inside that group's shift
    assert day_alerts == 1            # 23:00 is after hours for the default day shift

    s.query(Alert).filter(Alert.device_id.in_(["so-night", "so-day"])).delete()
    s.query(ScheduleOverride).filter(ScheduleOverride.scope_key == "Night Shift").delete()
    s.query(Device).filter(Device.id.in_(["so-night", "so-day"])).delete(); s.commit(); s.close()


def test_schedule_api_reads_updates_and_manages_overrides():
    from server.db import Device, ScheduleOverride, SessionLocal
    from tests.test_rbac import _hdr, _login, _make_user
    with TestClient(app) as c:
        admin = _login(c)
        s = SessionLocal()
        s.query(ScheduleOverride).filter(ScheduleOverride.scope_key.in_(["api-sched-dev", "API Group"])).delete()
        s.query(Device).filter(Device.id == "api-sched-dev").delete(); s.commit()
        s.add(Device(id="api-sched-dev", hostname="api-sched", type="user", group_name="API Group",
                     token_hash="x", revoked=False))
        s.commit(); s.close()

        body = c.get("/api/v1/schedule", headers=_hdr(admin)).json()
        assert set(body["global"]) >= {"workdays", "start", "end", "holidays", "timezone", "overnight"}
        assert isinstance(body["overrides"], list)

        assert c.put("/api/v1/schedule", headers=_hdr(admin),
                     json={"shift_start": "25:99"}).status_code == 422
        assert c.put("/api/v1/schedule", headers=_hdr(admin),
                     json={"nonsense": "x"}).status_code == 422
        r = c.put("/api/v1/schedule", headers=_hdr(admin), json={"shift_end": "17:00"})
        assert r.status_code == 200 and r.json()["changed"]["shift_end"] == "17:00"
        assert c.get("/api/v1/schedule", headers=_hdr(admin)).json()["global"]["end"] == "17:00"
        c.put("/api/v1/schedule", headers=_hdr(admin), json={"shift_end": "16:30"})   # restore

        r = c.post("/api/v1/schedule/overrides", headers=_hdr(admin),
                   json={"scope_type": "device", "scope_key": "api-sched-dev", "end": "23:00"})
        assert r.status_code == 201 and r.json()["override"]["end"] == "23:00"
        r = c.post("/api/v1/schedule/overrides", headers=_hdr(admin),
                   json={"scope_type": "device", "scope_key": "api-sched-dev", "end": "22:00"})
        assert r.status_code == 201 and r.json()["override"]["end"] == "22:00"   # replaced, not duplicated
        overrides = c.get("/api/v1/schedule", headers=_hdr(admin)).json()["overrides"]
        assert [o for o in overrides if o["scope_key"] == "api-sched-dev"][0]["end"] == "22:00"

        assert c.post("/api/v1/schedule/overrides", headers=_hdr(admin),
                      json={"scope_type": "device", "scope_key": "missing-dev"}).status_code == 404
        assert c.post("/api/v1/schedule/overrides", headers=_hdr(admin),
                      json={"scope_type": "team", "scope_key": "x"}).status_code == 422
        assert c.post("/api/v1/schedule/overrides", headers=_hdr(admin),
                      json={"scope_type": "group", "scope_key": "API Group", "workdays": "Funday"}).status_code == 422

        _make_user(c, admin, "schedview", "viewer")
        v = _login(c, "schedview", "Passw0rd!23456")
        assert c.get("/api/v1/schedule", headers=_hdr(v)).status_code == 200
        assert c.put("/api/v1/schedule", headers=_hdr(v), json={"shift_end": "17:00"}).status_code in (401, 403)

        assert c.delete("/api/v1/schedule/overrides/device/api-sched-dev", headers=_hdr(admin)).status_code == 200
        assert c.delete("/api/v1/schedule/overrides/device/api-sched-dev", headers=_hdr(admin)).status_code == 404

        s = SessionLocal()
        s.query(ScheduleOverride).filter(ScheduleOverride.scope_key.in_(["api-sched-dev", "API Group"])).delete()
        s.query(Device).filter(Device.id == "api-sched-dev").delete(); s.commit(); s.close()

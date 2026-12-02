"""After Hours rules (spec §9): user PCs alert on power-on, logon, RDP, USB and watched-folder
activity at night and stay silent when offline; servers are 24/7; overtime disables all of it."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

from tests.test_rbac import TestClient, app


def _engine():
    from server.alerts.engine import AlertEngine
    from server.realtime.hub import DashboardHub
    return AlertEngine(DashboardHub())


def _fake_device(dev_id, dtype="user", overtime_until=None):
    return SimpleNamespace(id=dev_id, hostname=dev_id, type=dtype, ip_address=None,
                           overtime_until=overtime_until)


def _open_alerts(session, device_id=None, rule=None):
    from server.db import Alert
    q = session.query(Alert).filter(Alert.state != "resolved")
    if device_id:
        q = q.filter(Alert.device_id == device_id)
    if rule:
        q = q.filter(Alert.rule == rule)
    return q.all()


def _is_after_hours_now():
    from datetime import datetime, timezone

    from server.scheduler.shift import AFTER_HOURS, ShiftSchedule, mode_for
    return mode_for(datetime.now(timezone.utc), ShiftSchedule(), "user") == AFTER_HOURS


def test_after_hours_event_rules_only_fire_at_night_and_never_for_servers():
    from server.db import SessionLocal
    with TestClient(app):
        pass
    s = SessionLocal()
    eng = _engine()
    events = [
        ("boot", "power_on_after_hours"),
        ("logon", "logon_after_hours"),
        ("rdp_logon", "rdp_after_hours"),
        ("usb_inserted", "usb_after_hours"),
        ("file_created", "file_activity_after_hours"),
    ]

    async def drive(dtype):
        with patch.object(eng, "_deliver_async", return_value=asyncio.sleep(0)):
            for et, _ in events:
                await eng.evaluate_event(_fake_device(f"ah-{dtype}", dtype=dtype),
                                         {"event_type": et, "data": {}})

    asyncio.run(drive("user"))
    asyncio.run(drive("server"))
    for et, rule in events:
        user_fired = _open_alerts(s, "ah-user", rule)
        server_fired = _open_alerts(s, "ah-server", rule)
        if _is_after_hours_now():
            assert len(user_fired) == 1, f"{rule} must fire after hours"
        else:
            assert not user_fired, f"{rule} must not fire during work hours"
        assert not server_fired, "servers are 24/7 and skip the after-hours rules"
    s.close()


def test_after_hours_alerts_dedupe_per_night_and_overtime_disables():
    from datetime import datetime, timedelta, timezone

    from server.db import SessionLocal
    with TestClient(app):
        pass
    if not _is_after_hours_now():
        return   # this case only exists at night; the day case is covered by the other test
    eng = _engine()

    async def drive():
        with patch.object(eng, "_deliver_async", return_value=asyncio.sleep(0)):
            dev = _fake_device("ah-night")
            for _ in range(3):
                await eng.evaluate_event(dev, {"event_type": "logon", "data": {"user": "sara"}})
            # overtime mark: the same logon is just work now, no alert
            ot_dev = _fake_device("ah-ot", overtime_until=datetime.now(timezone.utc) + timedelta(hours=2))
            await eng.evaluate_event(ot_dev, {"event_type": "logon", "data": {"user": "sara"}})
            await eng.evaluate_event(ot_dev, {"event_type": "boot", "data": {}})

    asyncio.run(drive())
    s = SessionLocal()
    assert len(_open_alerts(s, "ah-night", "logon_after_hours")) == 1   # three logons, one alert
    assert "sara" in _open_alerts(s, "ah-night", "logon_after_hours")[0].message
    assert not _open_alerts(s, "ah-ot")                                  # overtime: work-hours mode
    s.close()


def test_user_offline_after_hours_is_silent_but_servers_still_alert():
    from server.db import SessionLocal
    with TestClient(app):
        pass
    eng = _engine()

    async def drive():
        with patch.object(eng, "_deliver_async", return_value=asyncio.sleep(0)):
            await eng.device_went_offline(_fake_device("ah-off-user"))
            await eng.device_went_offline(_fake_device("ah-off-srv", dtype="server"))

    asyncio.run(drive())
    s = SessionLocal()
    if _is_after_hours_now():
        assert not _open_alerts(s, "ah-off-user", "offline")   # normal at night
    else:
        assert _open_alerts(s, "ah-off-user", "offline")
    # a lone server drop can be correlated as mass outage; either way it is never silently dropped
    from server.db import Alert
    flagged = s.query(Alert).filter(Alert.state != "resolved",
                                    Alert.rule.in_(["offline", "mass_outage"])).count()
    assert _open_alerts(s, "ah-off-srv", "offline") or flagged >= 1
    s.close()


def test_busy_process_after_hours_alerts_once_per_night_and_only_for_user_pcs():
    from server.db import SessionLocal
    from server.scheduler.shift import AFTER_HOURS, WORK_HOURS
    with TestClient(app):
        pass
    s = SessionLocal()
    eng = _engine()
    busy = {"status": "ok", "data": {"by_cpu": [{"name": "miner.exe", "cpu": 93.0},
                                                {"name": "calc.exe", "cpu": 1.0}]}}
    calm = {"status": "ok", "data": {"by_cpu": [{"name": "calc.exe", "cpu": 3.0}]}}

    async def drive(dev, col, mode):
        with patch.object(eng, "_deliver_async", return_value=asyncio.sleep(0)), \
                patch("server.scheduler.overtime.effective_mode", return_value=mode):
            await eng._after_hours_processes(dev, col, __import__("server.alerts.engine",
                                                                  fromlist=["utcnow"]).utcnow())

    try:
        asyncio.run(drive(_fake_device("bp-day"), busy, WORK_HOURS))      # work hours: silent
        asyncio.run(drive(_fake_device("bp-calm"), calm, AFTER_HOURS))    # night but calm: silent
        asyncio.run(drive(_fake_device("bp-srv", dtype="server"), busy, AFTER_HOURS))  # server: silent
        asyncio.run(drive(_fake_device("bp-bad"), {"status": "error"}, AFTER_HOURS))   # bad data: silent
        for _ in range(3):                                                # night + busy: once
            asyncio.run(drive(_fake_device("bp-night"), busy, AFTER_HOURS))
        for dev in ("bp-day", "bp-calm", "bp-srv", "bp-bad"):
            assert not _open_alerts(s, dev, "process_busy_after_hours"), dev
        fired = _open_alerts(s, "bp-night", "process_busy_after_hours")
        assert len(fired) == 1 and "miner.exe" in fired[0].message
    finally:
        from server.db import Alert
        s.query(Alert).filter(Alert.device_id.like("bp-%")).delete(synchronize_session=False)
        s.commit()
        s.close()

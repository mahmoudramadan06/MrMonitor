"""A finished operator uninstall must not raise an offline alert; a later heartbeat re-arms it."""
from __future__ import annotations

from datetime import timedelta

from tests.test_after_hours import _engine, _fake_device  # sets the test DB first
from tests.test_rbac import TestClient, app


def test_was_uninstalled_logic():
    from server.db import Device, DeviceEvent, SessionLocal, utcnow
    from server.alerts.engine import AlertEngine
    with TestClient(app):
        pass
    s = SessionLocal()
    try:
        now = utcnow()
        s.add(Device(id="un-1", hostname="un-1", type="server", token_hash="x", revoked=False,
                     last_seen=now - timedelta(minutes=2)))
        s.add(Device(id="un-2", hostname="un-2", type="server", token_hash="x", revoked=False,
                     last_seen=now - timedelta(minutes=2)))
        s.add(DeviceEvent(device_id="un-1", event_type="agent_uninstalled", severity="warning",
                          ts=now - timedelta(minutes=1), data={}))
        s.commit()
        assert AlertEngine._was_uninstalled("un-1") is True
        assert AlertEngine._was_uninstalled("un-2") is False          # never uninstalled
        d = s.get(Device, "un-1")
        d.last_seen = now + timedelta(minutes=5)                        # it reported again later
        s.commit()
        assert AlertEngine._was_uninstalled("un-1") is False
    finally:
        s.query(DeviceEvent).filter(DeviceEvent.device_id.in_(["un-1", "un-2"])).delete()
        s.query(Device).filter(Device.id.in_(["un-1", "un-2"])).delete()
        s.commit()
        s.close()


def test_offline_alert_skipped_after_uninstall():
    import asyncio
    from unittest.mock import patch

    from server.db import Alert, Device, DeviceEvent, SessionLocal, utcnow
    with TestClient(app):
        pass
    s = SessionLocal()
    try:
        now = utcnow()
        s.add(Device(id="un-3", hostname="un-3", type="server", token_hash="x", revoked=False,
                     last_seen=now - timedelta(minutes=2)))
        s.add(DeviceEvent(device_id="un-3", event_type="agent_uninstalled", severity="warning",
                          ts=now - timedelta(minutes=1), data={}))
        s.commit()
        eng = _engine()

        async def drive():
            with patch.object(eng, "_deliver_async", return_value=asyncio.sleep(0)):
                await eng.device_went_offline(_fake_device("un-3", dtype="server"))

        asyncio.run(drive())
        assert s.query(Alert).filter(Alert.device_id == "un-3").count() == 0
    finally:
        s.query(DeviceEvent).filter(DeviceEvent.device_id == "un-3").delete()
        s.query(Device).filter(Device.id == "un-3").delete()
        s.commit()
        s.close()

"""New-listener baseline (spec §9): learned once, persisted across restarts, re-alerts nothing."""
import asyncio
from unittest.mock import patch

from tests.test_rbac import TestClient, app


def _engine():
    from server.alerts.engine import AlertEngine
    from server.realtime.hub import DashboardHub
    return AlertEngine(DashboardHub())


def _ports_col(*ports):
    return {"status": "ok", "data": {"ports": [{"port": p, "address": "0.0.0.0", "pid": 100 + p} for p in ports]}}


def _alerted(session, device_id):
    from server.db import Alert
    return [a.rule for a in session.query(Alert)
            .filter(Alert.device_id == device_id, Alert.state != "resolved").all()]


def test_baseline_persists_across_engine_instances():
    from server.db import Alert, Device, ListenerBaseline, SessionLocal, utcnow
    with TestClient(app):
        pass
    s = SessionLocal()
    s.query(Alert).filter(Alert.device_id == "lb-1").delete()
    s.query(ListenerBaseline).filter(ListenerBaseline.device_id == "lb-1").delete()
    if not s.get(Device, "lb-1"):
        s.add(Device(id="lb-1", hostname="lb-box", type="user", token_hash="t", revoked=False))
    s.commit()

    async def drive(engine, *ports):
        with patch.object(engine, "_deliver_async", return_value=asyncio.sleep(0)):
            await engine._evaluate_listeners(s.get(Device, "lb-1"), _ports_col(*ports), utcnow())

    eng1 = _engine()
    asyncio.run(drive(eng1, 135, 445))                      # first report: learn, no alerts
    assert _alerted(s, "lb-1") == []
    row = s.get(ListenerBaseline, "lb-1")
    assert row is not None and set(row.ports) == {135, 445}

    eng2 = _engine()                                        # "server restarted"
    assert "lb-1" not in eng2._ports                        # nothing in memory
    asyncio.run(drive(eng2, 135, 445, 9999))                # one genuinely new port
    assert _alerted(s, "lb-1") == ["new_listener_9999"]     # alerts exactly once

    eng3 = _engine()                                        # another "restart"
    asyncio.run(drive(eng3, 135, 445, 9999))
    s.expire_all()
    assert _alerted(s, "lb-1") == ["new_listener_9999"]     # no re-alert after the restart

    s.query(Alert).filter(Alert.device_id == "lb-1").delete()
    s.query(ListenerBaseline).filter(ListenerBaseline.device_id == "lb-1").delete()
    s.query(Device).filter(Device.id == "lb-1").delete()
    s.commit(); s.close()

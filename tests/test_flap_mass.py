"""Flap detection (4+ transitions/10min collapse) and mass-outage correlation."""
import asyncio
from types import SimpleNamespace
from unittest.mock import patch

from tests.test_rbac import TestClient, app


def _engine():
    from server.alerts.engine import AlertEngine
    from server.realtime.hub import DashboardHub
    return AlertEngine(DashboardHub())


def _device(dev_id, host, dtype="user"):
    from server.db import Device, SessionLocal
    with TestClient(app):
        pass
    s = SessionLocal()
    d = s.get(Device, dev_id)
    if d is None:
        d = Device(id=dev_id, hostname=host, type=dtype, token_hash="t", revoked=False)
        s.add(d); s.commit()
    s.close()
    return SimpleNamespace(id=dev_id, hostname=host, type=dtype, ip_address=None)


def test_flap_detection_collapses_into_one_alert():
    from server.db import Alert, SessionLocal, utcnow
    dev = _device("flap-1", "flap-box")
    eng = _engine()

    async def drive():
        now = utcnow()
        with patch.object(eng, "_deliver_async", return_value=asyncio.sleep(0)):
            for _ in range(3):                       # open/resolve/open/resolve/open...
                await eng._open(dev, "cpu", "warning", "cpu hot", now)
                await eng._resolve(dev, "cpu", now)
            await eng._open(dev, "cpu", "warning", "cpu hot", now)   # 6th transition -> flap

    asyncio.run(drive())
    s = SessionLocal()
    alerts = s.query(Alert).filter_by(device_id="flap-1").all()
    rules = [a.rule for a in alerts if a.state != "resolved"]
    assert "flapping" in rules                       # one flapping alert exists
    assert "cpu" not in rules                        # individual cpu alert suppressed/resolved
    # further opens during suppression window are dropped entirely
    eng2 = _engine()
    eng2._flap_suppress_until = dict(eng._flap_suppress_until)
    eng2._transitions = dict(eng._transitions)

    async def more():
        with patch.object(eng2, "_deliver_async", return_value=asyncio.sleep(0)):
            await eng2._open(dev, "cpu", "warning", "cpu hot again", utcnow())
    asyncio.run(more())
    assert s.query(Alert).filter_by(device_id="flap-1", rule="cpu",
                                    ).filter(Alert.state != "resolved").count() == 0
    s.close()


def test_mass_outage_one_alert_and_suppression():
    from server.db import Alert, Device, SessionLocal
    eng = _engine()
    # small fleet: 4 devices, default share 0.5 / min 3 -> 3 offlines in 60 s trigger it
    devs = [_device(f"mass-{i}", f"mass-box-{i}") for i in range(4)]

    async def drive():
        with patch.object(eng, "_deliver_async", return_value=asyncio.sleep(0)), \
             patch.object(eng, "_deliver_mass", return_value=asyncio.sleep(0)):
            for d in devs[:3]:
                await eng.device_went_offline(d)
            # 4th device drops inside the suppression window: no individual alert either
            await eng.device_went_offline(devs[3])

    asyncio.run(drive())
    s = SessionLocal()
    mass = s.query(Alert).filter_by(rule="mass_outage", state="open").all()
    assert len(mass) == 1 and mass[0].device_id is None
    assert "3 of" in mass[0].message or "4 of" in mass[0].message
    # individual offline alerts for the suppressed devices must not exist
    individual = s.query(Alert).filter(Alert.rule == "offline", Alert.state != "resolved").count()
    assert individual <= 1  # at most the very first one before correlation kicked in
    # fleet recovery resolves the mass alert
    async def recover():
        for d in devs:
            await eng.device_came_online(d)
    asyncio.run(recover())
    assert s.query(Alert).filter_by(rule="mass_outage", state="open").count() == 0
    s.close()


def test_two_devices_offline_is_not_a_mass_outage():
    from server.db import Alert, SessionLocal
    eng = _engine()
    # servers: offline is an alert around the clock (user PCs are silent after hours by design)
    devs = [_device("solo-1", "solo-box-1", dtype="server"), _device("solo-2", "solo-box-2", dtype="server")]

    async def drive():
        with patch.object(eng, "_deliver_async", return_value=asyncio.sleep(0)):
            for d in devs:
                await eng.device_went_offline(d)     # only 2: below min count
    asyncio.run(drive())
    s = SessionLocal()
    assert s.query(Alert).filter_by(rule="mass_outage", state="open").count() == 0
    assert s.query(Alert).filter(Alert.rule == "offline", Alert.state != "resolved").count() == 2
    s.close()

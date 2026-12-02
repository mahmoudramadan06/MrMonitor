"""An alert that resolved must be able to fire again for the same device+rule."""
import asyncio
from tests.test_rbac import TestClient, app


class Hub:
    async def broadcast(self, m): pass


def test_alert_reopens_after_resolve():
    from server.alerts.engine import AlertEngine
    from server.db import Alert, Device, SessionLocal, utcnow
    with TestClient(app):
        s = SessionLocal()
        if s.get(Device, "ro-1") is None:
            s.add(Device(id="ro-1", hostname="ro-01", type="server", token_hash="y", revoked=False))
        s.query(Alert).filter(Alert.device_id == "ro-1").delete(); s.commit()
        d = s.get(Device, "ro-1")
        e = AlertEngine(Hub())
        async def cycle():
            await e._open(d, "disk_low", "warning", "first", utcnow())
            await e._resolve(d, "disk_low", utcnow())
            await e._open(d, "disk_low", "warning", "second", utcnow())
        asyncio.run(cycle())
        rows = s.query(Alert).filter(Alert.device_id == "ro-1").order_by(Alert.id).all()
        s.close()
        assert [(r.message, r.state) for r in rows] == [("first", "resolved"), ("second", "open")]

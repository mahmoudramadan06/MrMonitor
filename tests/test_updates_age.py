"""Updates pending too long (spec §8): measured from the oldest snapshot of the unbroken pending run."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from tests.test_rbac import TestClient, app


def _engine():
    from server.alerts.engine import AlertEngine
    from server.realtime.hub import DashboardHub
    return AlertEngine(DashboardHub())


def _open(session, dev):
    from server.db import Alert
    return session.query(Alert).filter(Alert.device_id == dev, Alert.rule == "updates_pending_long",
                                       Alert.state != "resolved").all()


def test_updates_pending_long_opens_resolves_and_ignores_short_or_broken_runs():
    from server.db import Alert, SessionLocal, UpdatesSnapshot
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    with TestClient(app):
        s = SessionLocal()
        dev = SimpleNamespace(id="upd-1", hostname="upd-1", type="user", ip_address=None)

        def snap(days_ago, pending, sec=0, h="h"):
            s.add(UpdatesSnapshot(device_id="upd-1", received_at=now - timedelta(days=days_ago),
                                  content_hash=f"{h}{days_ago}{pending}", pending_count=pending,
                                  updates=[{"title": "x", "is_security": True}] * sec))

        async def run(engine, at):
            with patch.object(engine, "_deliver_async", return_value=asyncio.sleep(0)):
                await engine._evaluate_updates_age(dev, {"status": "ok"}, at)

        try:
            # 1) pending only 5 days: no alert (default threshold 14 days)
            snap(5, 3); s.commit()
            e = _engine(); asyncio.run(run(e, now))
            assert _open(s, "upd-1") == []
            # 2) an unbroken run of 20 days: alert, with the security count from the latest snapshot
            s.query(UpdatesSnapshot).delete(); snap(20, 4); snap(10, 5, sec=2); snap(1, 6, sec=2); s.commit()
            e = _engine(); asyncio.run(run(e, now))
            fired = _open(s, "upd-1")
            assert len(fired) == 1 and "6 Windows updates pending for 20 days" in fired[0].message
            assert "2 security" in fired[0].message
            # 3) throttle: a second call inside 10 minutes does nothing new (and does not duplicate)
            asyncio.run(run(e, now + timedelta(minutes=1)))
            assert len(_open(s, "upd-1")) == 1
            # 4) everything installed (latest snapshot 0 pending): resolved
            snap(0, 0); s.commit()
            asyncio.run(run(e, now + timedelta(minutes=20)))
            assert _open(s, "upd-1") == []
            # 5) a clean snapshot in the middle breaks the run: only the recent 3 days count
            s.query(UpdatesSnapshot).delete(); snap(20, 4); snap(8, 0); snap(3, 2); s.commit()
            e = _engine(); asyncio.run(run(e, now + timedelta(minutes=40)))
            assert _open(s, "upd-1") == []
        finally:
            s.query(UpdatesSnapshot).filter(UpdatesSnapshot.device_id == "upd-1").delete()
            s.query(Alert).filter(Alert.device_id == "upd-1").delete()
            s.commit(); s.close()

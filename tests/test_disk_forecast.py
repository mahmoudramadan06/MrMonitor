"""Disk-full forecast (spec §8)."""
from __future__ import annotations

import asyncio
import math
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from server.alerts.disk_forecast import days_to_full
from tests.test_rbac import TestClient, app

T0 = datetime(2026, 11, 20, tzinfo=timezone.utc)


def _series(start, per_day, days=6, step_h=1, noise=0.0):
    out = []
    for i in range(int(days * 24 / step_h)):
        t = T0 + timedelta(hours=i * step_h)
        out.append((t, start + per_day * (i * step_h / 24) + noise * math.sin(i)))
    return out


def test_forecast_math():
    res = days_to_full(_series(50, 5.0))                  # 50% + 5 pts/day, 6 days -> ~78% now
    assert res and abs(res[1] - 5.0) < 0.05 and 4.0 < res[0] < 5.0
    assert days_to_full(_series(50, 0.0)) is None         # flat
    assert days_to_full(_series(80, -2.0)) is None        # shrinking
    assert days_to_full(_series(50, 5.0, days=1)) is None  # under two days of history
    sawtooth = [(T0 + timedelta(hours=i), 40.0 + (i % 24) * 2) for i in range(144)]
    assert days_to_full(sawtooth) is None                 # daily cycle, not a trend
    assert days_to_full(_series(50, 5.0)[:10]) is None    # too few points


def test_engine_opens_resolves_and_defers_to_low_disk_alert():
    from server.db import Alert, MetricRollup, SessionLocal
    now = T0 + timedelta(days=6)
    with TestClient(app):
        s = SessionLocal()
        dev = SimpleNamespace(id="fc-1", hostname="fc-1", type="server", ip_address=None)

        def seed(start, per_day):
            s.query(MetricRollup).filter(MetricRollup.device_id == "fc-1").delete()
            for t, v in _series(start, per_day, step_h=1):
                s.add(MetricRollup(device_id="fc-1", bucket=t, samples=60, disk_max=v))
            s.commit()

        def open_alerts():
            return s.query(Alert).filter(Alert.device_id == "fc-1", Alert.rule == "disk_predicted_full",
                                         Alert.state != "resolved").all()

        async def run(engine, at):
            with patch.object(engine, "_deliver_async", return_value=asyncio.sleep(0)):
                await engine._evaluate_disk_forecast(dev, at)

        from server.alerts.engine import AlertEngine
        from server.realtime.hub import DashboardHub
        try:
            seed(30, 5.0)                                  # ~58% now, +5/day: ~8 days
            e = AlertEngine(DashboardHub()); asyncio.run(run(e, now))
            fired = open_alerts()
            assert len(fired) == 1 and "5.0 points/day" in fired[0].message
            seed(30, 0.2)                                  # slow growth: >14 days, resolves
            asyncio.run(run(e, now + timedelta(hours=2)))
            assert open_alerts() == []
            seed(75, 3.0)                                  # already ~93% used (7% free < 10%): left to disk_low
            e = AlertEngine(DashboardHub()); asyncio.run(run(e, now + timedelta(hours=4)))
            assert open_alerts() == []
        finally:
            s.query(MetricRollup).filter(MetricRollup.device_id == "fc-1").delete()
            s.query(Alert).filter(Alert.device_id == "fc-1").delete()
            s.commit(); s.close()

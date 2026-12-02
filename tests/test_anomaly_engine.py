"""The anomaly engine path: settings switch -> rollups -> one cpu_anomaly and one net_tx_anomaly alert."""
import asyncio
import random
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

from tests.test_after_hours import _engine, _fake_device  # sets the test DB first
from tests.test_rbac import TestClient, app

DEV = "anom-dev"


def _seed(spike):
    from server.db import MetricRollup, SessionLocal
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    now -= timedelta(minutes=now.minute % 5)
    rnd = random.Random(3)
    s = SessionLocal()
    s.query(MetricRollup).filter(MetricRollup.device_id == DEV).delete()
    t = now - timedelta(days=21)
    rows = []
    while t <= now:
        hot = spike and t > now - timedelta(minutes=15)
        rows.append(MetricRollup(device_id=DEV, bucket=t, samples=60,
                                 cpu_avg=95.0 if hot else 20 + rnd.uniform(-2, 2),
                                 net_tx_avg=30e6 if hot else 200e3 + rnd.uniform(-5e4, 5e4)))
        t += timedelta(minutes=5)
    s.add_all(rows)
    s.commit()
    s.close()
    return now


def _run(spike, enabled):
    from server import settings as st
    from server.db import MetricRollup, SessionLocal
    with TestClient(app):
        now = _seed(spike)
        s = SessionLocal()
        st.set_threshold(s, "anomaly_enabled", "1" if enabled else "0")
        s.commit()
        s.close()
        eng = _engine()
        eng._open = AsyncMock()
        eng._resolve = AsyncMock()
        try:
            asyncio.run(eng._evaluate_cpu_anomaly(_fake_device(DEV, dtype="user"), now + timedelta(minutes=1)))
        finally:
            s = SessionLocal()
            s.query(MetricRollup).filter(MetricRollup.device_id == DEV).delete()
            st.set_threshold(s, "anomaly_enabled", "0")
            s.commit()
            s.close()
        return eng


def test_spike_opens_both_alerts():
    eng = _run(spike=True, enabled=True)
    rules = sorted(c.args[1] for c in eng._open.await_args_list)
    assert rules == ["cpu_anomaly", "net_tx_anomaly"]


def test_normal_day_opens_nothing():
    eng = _run(spike=False, enabled=True)
    assert eng._open.await_count == 0


def test_switch_off_is_silent():
    eng = _run(spike=True, enabled=False)
    assert eng._open.await_count == 0

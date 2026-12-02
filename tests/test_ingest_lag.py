"""Ingest lag alert (spec §8, System)."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from tests.test_rbac import TestClient, app


def test_lag_measures_depth_and_oldest_age():
    from server.realtime.ingest import IngestPipeline
    p = IngestPipeline.__new__(IngestPipeline)
    p._queue = asyncio.Queue(maxsize=10)
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    assert p.lag(now) == (0, 0.0)
    p._queue.put_nowait(("metric", {}, now - timedelta(seconds=45)))
    p._queue.put_nowait(("metric", {}, now - timedelta(seconds=5)))
    depth, age = p.lag(now)
    assert depth == 2 and abs(age - 45) < 0.01
    assert p._queue.qsize() == 2                       # peeking must not consume


def test_engine_opens_with_hysteresis_and_resolves():
    from server.alerts.engine import AlertEngine
    from server.db import Alert, SessionLocal
    from server.realtime.hub import DashboardHub
    now = datetime.now(timezone.utc)
    with TestClient(app):
        s = SessionLocal()
        e = AlertEngine(DashboardHub())

        def open_alerts():
            s.expire_all()
            return s.query(Alert).filter(Alert.rule == "ingest_lag", Alert.state != "resolved").all()

        async def run(depth, age, at):
            with patch.object(e, "_deliver_async", return_value=asyncio.sleep(0)):
                await e.evaluate_ingest_lag(depth, age, at)
        try:
            asyncio.run(run(10, 1.0, now));            assert open_alerts() == []      # healthy
            asyncio.run(run(50, 40.0, now))                                            # slow: opens
            fired = open_alerts()
            assert len(fired) == 1 and fired[0].device_id is None and "40 s" in fired[0].message
            asyncio.run(run(50, 40.0, now));           assert len(open_alerts()) == 1  # no duplicate
            asyncio.run(run(50, 20.0, now));           assert len(open_alerts()) == 1  # between: stays open
            asyncio.run(run(5000, 0.0, now));          assert len(open_alerts()) == 1  # deep queue also counts
            asyncio.run(run(10, 1.0, now));            assert open_alerts() == []      # well below: resolves
            for _ in range(10):                                                        # healthy ticks: no flap
                asyncio.run(run(0, 0.0, now))
            flaps = s.query(Alert).filter(Alert.rule == "flapping", Alert.message.like("%ingest_lag%")).count()
            assert flaps == 0
        finally:
            s.query(Alert).filter(Alert.rule.in_(("ingest_lag", "flapping"))).delete(synchronize_session=False); s.commit(); s.close()

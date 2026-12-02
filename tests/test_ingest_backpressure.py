"""A full ingest queue slows the sender down instead of dropping rows; only a long stall drops."""
import asyncio
from datetime import datetime, timezone

from tests.test_rbac import TestClient, app  # noqa: F401  (sets the test DB first)


def _pipe():
    from server.realtime.hub import DashboardHub  # noqa: F401
    from server.realtime import ingest
    from server.realtime.state import LiveStore
    p = ingest.IngestPipeline.__new__(ingest.IngestPipeline)
    p._queue = asyncio.Queue(maxsize=2)
    p.dropped = 0
    return ingest, p


def test_waits_then_succeeds_when_writer_drains():
    ingest, p = _pipe()
    now = datetime.now(timezone.utc)

    async def run():
        await p._enqueue("metric", {"a": 1}, now)
        await p._enqueue("metric", {"a": 2}, now)
        third = asyncio.create_task(p._enqueue("metric", {"a": 3}, now))
        await asyncio.sleep(0.05)
        assert not third.done()               # blocked, not dropped
        p._queue.get_nowait()                 # the writer drains one row
        await asyncio.wait_for(third, 1)

    asyncio.run(run())
    assert p.dropped == 0 and p._queue.qsize() == 2


def test_drops_and_counts_after_the_wait_limit():
    ingest, p = _pipe()
    now = datetime.now(timezone.utc)
    old = ingest.BACKPRESSURE_S
    ingest.BACKPRESSURE_S = 0.1
    try:
        async def run():
            for i in range(3):
                await p._enqueue("metric", {"a": i}, now)
        asyncio.run(run())
    finally:
        ingest.BACKPRESSURE_S = old
    assert p.dropped == 1

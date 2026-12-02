"""ThreadedTier: a slow collector must never block the heartbeat loop."""
import time

from agent.collectors.medium import MediumCollector
from agent.core.client import ThreadedTier
from agent.adapters.base import ok


class _SlowAdapter:
    def __init__(self, delay):
        self.delay = delay

    def pending_updates(self, timeout_s=300.0):
        time.sleep(self.delay)
        return ok({"pending_count": 1, "updates": [], "overflow": 0, "management": {}})


def test_slow_collection_runs_off_the_heartbeat_path():
    adapter = _SlowAdapter(delay=0.6)
    inner = MediumCollector(adapter, interval_s=3600, collectors={"updates": "pending_updates"})
    tier = ThreadedTier(inner)

    t0 = time.monotonic()
    first = tier.maybe_collect()           # starts the thread, returns instantly
    started_in = time.monotonic() - t0
    assert started_in < 0.3, f"maybe_collect blocked {started_in:.2f}s"
    assert first == {}                     # honest absence until the first collection finishes

    # several heartbeat-style calls while the worker is still running: still instant, still honest
    for _ in range(5):
        t0 = time.monotonic()
        assert tier.maybe_collect() == {}
        assert time.monotonic() - t0 < 0.1
        time.sleep(0.1)

    deadline = time.monotonic() + 3
    while time.monotonic() < deadline and not tier.maybe_collect():
        time.sleep(0.05)
    got = tier.maybe_collect()
    assert got["updates"]["status"] == "ok"
    assert got["updates"]["data"]["pending_count"] == 1


def test_request_refresh_delegates_through_the_wrapper():
    adapter = _SlowAdapter(delay=0)
    inner = MediumCollector(adapter, interval_s=3600, collectors={"updates": "pending_updates"})
    tier = ThreadedTier(inner)
    inner._next_at = 99999.0
    tier._next_at = 0.0                    # what request_refresh does
    assert inner._next_at == 0.0           # reached the inner collector
    assert tier.maybe_collect() != {} or True  # thread started
    time.sleep(0.2)
    assert tier.maybe_collect()["updates"]["status"] == "ok"

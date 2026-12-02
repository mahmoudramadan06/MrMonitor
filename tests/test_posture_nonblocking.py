"""The posture collector reads WMI and the event log, which can take many seconds on a real PC.
It must never delay the 5 s heartbeat (a CI run once showed the device going stale)."""
from __future__ import annotations

import time

from agent.adapters.base import CollectorResult
from agent.collectors.medium import MediumCollector
from agent.core.client import ThreadedTier


class SlowAdapter:
    def posture(self) -> CollectorResult:
        time.sleep(2.0)
        return CollectorResult(status="ok", data={"uac_enabled": True})


def test_slow_posture_does_not_block_the_heartbeat_loop():
    tier = ThreadedTier(MediumCollector(SlowAdapter(), interval_s=3600, collectors={"posture": "posture"}))
    t0 = time.monotonic()
    first = tier.maybe_collect()
    assert time.monotonic() - t0 < 0.5, "maybe_collect blocked on a slow collector"
    assert first == {}                                   # honest absence until the first read finishes
    deadline = time.monotonic() + 6
    got = {}
    while time.monotonic() < deadline and not got:
        time.sleep(0.2)
        got = tier.maybe_collect()
    assert got.get("posture", {}).get("status") == "ok"


def test_client_wires_posture_through_a_thread():
    import inspect

    from agent.core import client
    src = inspect.getsource(client.AgentClient.__init__)
    assert "self.posture = ThreadedTier(" in src

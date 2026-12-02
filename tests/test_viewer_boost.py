"""Viewer boost: fast heartbeats while a device page is open, auto-revert after the TTL."""
import asyncio
import json

from agent.config import AgentConfig
from agent.core.client import AgentClient


def _client(base=15):
    c = AgentClient.__new__(AgentClient)           # only the rate state is under test
    c.cfg = AgentConfig(fast_interval_s=base)
    c._boost_until, c._boost_s = 0.0, 0
    c._rate_changed = asyncio.Event()
    return c


def test_agent_boost_applies_bounds_and_expires():
    c = _client(15)
    assert c.effective_interval(100.0) == 15.0
    c.apply_rate(5, 60, now=100.0)
    assert c.effective_interval(110.0) == 5.0           # boosted
    assert c.effective_interval(161.0) == 15.0          # TTL lapsed: back to baseline, no cleanup needed
    c.apply_rate(0, 9999, now=200.0)                    # absurd values are clamped, not trusted
    assert c._boost_s == 2 and c._boost_until == 500.0
    c.apply_rate("fast", None, now=300.0)               # garbage is ignored
    assert c._boost_s == 2 and c._boost_until == 500.0


def test_boost_never_slows_an_agent_that_is_already_faster():
    c = _client(3)
    c.apply_rate(10, 60, now=0.0)
    assert c.effective_interval(1.0) == 3.0


def test_forwarder_rate_limits_and_only_counts_delivered():
    from server.realtime.boost import RENEW_S, BoostForwarder

    class Hub:
        def __init__(self, ok): self.ok, self.sent = ok, []
        async def send(self, device_id, msg):
            self.sent.append((device_id, msg)); return self.ok

    async def run():
        f, hub = BoostForwarder(), Hub(True)
        assert await f.watch(hub, "d1", now=0.0)
        assert not await f.watch(hub, "d1", now=RENEW_S - 1)       # too soon: not re-sent
        assert await f.watch(hub, "d1", now=RENEW_S + 1)           # renewed
        assert await f.watch(hub, "d2", now=1.0)                   # other device independent
        assert hub.sent[0][1] == {"type": "rate", "fast_interval_s": 5, "ttl_s": 60}
        off = Hub(False)
        assert not await f.watch(off, "d3", now=0.0)               # agent offline: nothing recorded
        assert await f.watch(Hub(True), "d3", now=1.0)             # so a later watch still goes out
    asyncio.run(run())


def test_dashboard_watch_message_reaches_the_agent_hub(monkeypatch):
    from fastapi.testclient import TestClient
    import server.main as m
    from tests.test_rbac import _login

    sent = []

    async def fake_send(device_id, message):
        sent.append((device_id, message)); return True

    monkeypatch.setattr(m._agent_hub, "send", fake_send)
    m._boost._last.clear()
    with TestClient(m.app) as c:
        token = _login(c)
        with c.websocket_connect(f"/ws/dashboard?token={token}") as ws:
            ws.receive_text()                                      # snapshot
            ws.send_text(json.dumps({"type": "watch", "device_id": "dev-watch-1"}))
            ws.send_text("not json")                               # junk must not kill the socket
            ws.send_text(json.dumps({"type": "watch", "device_id": 42}))
            ws.send_text(json.dumps({"type": "watch", "device_id": "dev-watch-1"}))   # rate-limited
            for _ in range(20):
                if sent: break
                import time; time.sleep(0.05)
    assert sent == [("dev-watch-1", {"type": "rate", "fast_interval_s": 5, "ttl_s": 60})]


def test_idle_cadence_is_what_welcome_hands_out():
    from server import config
    assert config.IDLE_FAST_S == 5 and config.BOOST_FAST_S == 5      # defaults keep old behaviour
